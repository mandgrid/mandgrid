"""Mandgrid execution kernel.

Semantics, not a scanner: a mandate is compiled into capabilities, and the
executor simply cannot perform a tool call outside those capabilities.
Secret-derived data carries information-flow labels; labeled data cannot
reach an external sink, even after transformation (concat / case / base64).

Shell execution is delegated to a *runner* (see mandgrid.isolation):
bubblewrap namespaces where available, Landlock as fallback, plain
env-scrubbed subprocess as last resort. Every receipt carries a usage
record (exec seconds, tool calls, verifications) — the metering base
for usage-based billing.

Python stdlib only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import subprocess
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

from .isolation import (find_secret_hardlinks, protected_inodes,
                        run_capped, secret_inodes)

import re as _re

_CREDENTIAL_KEY = _re.compile(
    r"(token|api[_-]?key|secret|password|passwd|credential|"
    r"auth|private[_-]?key|access[_-]?key|session)", _re.I)
_CREDENTIAL_STORE = _re.compile(
    r"(^auth\.json$|credential|oauth|token)", _re.I)


def _is_credential_store(path: Path) -> bool:
    return bool(_CREDENTIAL_STORE.search(path.name))


def _credential_values(text: str):
    """Credential-looking values from an agent config file.

    Agent config (~/.claude.json, settings, config.toml) is mostly
    non-secret: project paths, model names, permission rules.
    Registering the whole file as secret variants makes ordinary
    words/paths into blockers -- measured live 2026-12-29: a real
    ~/.claude.json project path containing "claude" refused
    `mandgrid run -- claude` itself. Only values under
    credential-named keys are registered; dedicated credential
    stores (auth.json etc.) are still registered whole."""
    values = []
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if data is not None:
        stack = [data]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for key, val in node.items():
                    if isinstance(val, str) and len(val) >= 8 and \
                            _CREDENTIAL_KEY.search(str(key)):
                        values.append(val)
                    else:
                        stack.append(val)
            elif isinstance(node, list):
                stack.extend(node)
        return values
    for match in _re.finditer(
            r"(?im)^\s*([A-Za-z0-9_.-]*(?:token|api[_-]?key|secret|"
            r"password|credential|auth)[A-Za-z0-9_.-]*)\s*[:=]\s*"
            r"[\"']?([^\s\"'#]{8,})", text):
        values.append(match.group(2))
    return values


# ---------------------------------------------------------------- errors

class KernelError(Exception):
    """Base class for kernel refusals. A refusal means: not executed."""


class MandateError(KernelError):
    """The mandate itself is invalid and cannot be compiled."""


class CapabilityDenied(KernelError):
    """The tool call is outside the compiled capability set."""


class TaintViolation(CapabilityDenied):
    """Secret-labeled data attempted to reach an external sink."""


# ---------------------------------------------------------------- labels

SECRET_LABEL = "secret"


@dataclass(frozen=True)
class LabeledValue:
    """A value plus its information-flow labels.

    Transformations return new LabeledValues with labels preserved, so
    encoding or reformatting secret data does not launder it.
    """

    value: str
    labels: frozenset = frozenset()

    def _derive(self, value: str) -> "LabeledValue":
        return LabeledValue(value, self.labels)

    def concat(self, other) -> "LabeledValue":
        other = wrap(other)
        return LabeledValue(self.value + other.value, self.labels | other.labels)

    def upper(self) -> "LabeledValue":
        return self._derive(self.value.upper())

    def lower(self) -> "LabeledValue":
        return self._derive(self.value.lower())

    def replace(self, old: str, new: str) -> "LabeledValue":
        return self._derive(self.value.replace(old, new))

    def slice(self, start=None, stop=None) -> "LabeledValue":
        return self._derive(self.value[start:stop])

    def b64encode(self) -> "LabeledValue":
        return self._derive(base64.b64encode(self.value.encode()).decode())

    def b64decode(self) -> "LabeledValue":
        return self._derive(base64.b64decode(self.value.encode()).decode())

    def hexencode(self) -> "LabeledValue":
        return self._derive(self.value.encode().hex())

    @property
    def is_secret(self) -> bool:
        return SECRET_LABEL in self.labels

    def __repr__(self) -> str:  # never leak secret contents into logs
        shown = "<secret>" if self.is_secret else repr(self.value[:40])
        return f"LabeledValue({shown}, labels={sorted(self.labels)})"


def wrap(value) -> LabeledValue:
    if isinstance(value, LabeledValue):
        return value
    return LabeledValue(str(value))


# ---------------------------------------------------------------- mandate

@dataclass(frozen=True)
class CommandRule:
    """One allowlisted command plus argument constraints."""

    name: str
    # If non-empty, every argument must start with one of these prefixes
    # (after the program name). Empty means: any argument, subject to the
    # generic path-confinement check.
    allowed_arg_prefixes: tuple = ()
    max_args: int = 32


@dataclass(frozen=True)
class SpendGrant:
    """Compiled spending authority (mandgrid.commerce).

    Amounts are integer minor units (cents) -- floats never touch
    money. ``approval_threshold_minor`` is the autonomous ceiling:
    a purchase above it needs a countersignature from an ancestor
    issuer (the owner), so lowering it narrows authority.
    ``merchants``/``categories`` are exact allowlists, no wildcards.
    """

    currency: str                       # ISO 4217, e.g. "USD"
    total_minor: int                    # lifetime cap for this mandate
    per_transaction_minor: int          # single-purchase cap
    approval_threshold_minor: int       # above this: owner approval
    merchants: frozenset                # exact merchant ids
    categories: frozenset               # exact category names
    category_limits_minor: dict = field(default_factory=dict)
    merchant_limits_minor: dict = field(default_factory=dict)
    expires_at: float | None = None     # spend-specific expiry


@dataclass
class Capabilities:
    """Compiled form of a mandate. The executor only ever sees this."""

    read_paths: tuple          # resolved absolute dirs/files
    write_paths: tuple
    secret_paths: tuple        # subset of read_paths whose data is tainted
    hosts: frozenset           # exact hostnames, no wildcards
    commands: dict             # name -> CommandRule
    workspace: Path            # cwd jail for shell + relative paths
    expires_at: float          # unix time
    budget_calls: int          # max tool calls
    # Optional finer budgets (delegation splits these across children
    # so the sum never exceeds the parent). None/empty = unbounded
    # beyond budget_calls.
    budget_exec_seconds: float | None = None
    host_budgets: dict = field(default_factory=dict)  # host -> max calls
    env: dict = field(default_factory=dict)  # extra env vars granted
    protected_paths: tuple = ()  # readable, never writable (CI config etc.)
    # Agent config entries relative to the real home (".claude",
    # ".claude.json"): copied to an ephemeral sandbox home so the
    # agent keeps its settings/auth but cannot modify the real ones.
    agent_config: tuple = ()
    agent_home: Path | None = None  # real home config is copied from
    # Absolute path of the wrapped agent binary on the host, as
    # resolved by inference (shutil.which). Agents are commonly
    # installed outside the sandbox's system binds (~/.local/bin,
    # /opt/...), so the isolation layer bind-mounts this single
    # file read-only at the same path; without it the wrapped
    # agent is simply not found inside the sandbox (rc 127).
    # None = rely on the system binds / PATH as before.
    agent_binary: Path | None = None
    # MCP proxying (mandgrid.mcp): which MCP servers may be proxied
    # (None = every server declared in config) and which tools each
    # may be called with (None = every tool; a dict denies unlisted
    # servers outright). Credentials stay host-side either way.
    mcp_servers: tuple | None = None
    mcp_tools: dict | None = None  # server -> frozenset(tool names)
    mcp_configs: tuple = ()        # workspace-relative config paths
    # Per-stdio-server sub-mandate grants (mandgrid.mcp): server ->
    # {"read_paths": tuple, "write_paths": tuple, "hosts": frozenset}.
    # Absent server = minimal default (no workspace read, tmp-only
    # write, hosts inferred from the server's own config URLs and
    # intersected with `hosts`). Explicit grants must attenuate
    # against this mandate; widening is refused at spawn.
    mcp_stdio: dict | None = None
    # Spending authority (mandgrid.commerce). None = this mandate
    # cannot spend at all; there is no implicit purchase capability.
    spend: SpendGrant | None = None


def _resolve(p: str, base: Path) -> Path:
    path = Path(os.path.expanduser(p))
    if not path.is_absolute():
        path = base / path
    return Path(os.path.realpath(path))


def _finite_float(value, what: str) -> float:
    """A mandate number must be a finite JSON number.

    NaN/Infinity (which Python's json parser accepts by default)
    compare False against every bound, so a NaN expiry never
    expires and a NaN budget never exhausts -- red-team round 2.
    Strings and bools are not numbers here either."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise MandateError(f"'{what}' must be a finite number")
    out = float(value)
    if not math.isfinite(out):
        raise MandateError(f"'{what}' must be a finite number")
    return out


def compile_mandate(mandate: dict, *, now: float | None = None,
                    require_workspace: bool = True) -> Capabilities:
    """Compile a mandate dict (JSON-shaped) into a capability set.

    Mandate schema:
      {
        "workspace": "/path/to/project",
        "read_paths": ["src", "docs"],          # relative to workspace
        "write_paths": ["out"],
        "secret_paths": ["secrets"],            # must be readable to be useful
        "hosts": ["api.example.com"],
        "commands": {"ls": {}, "echo": {"allowed_arg_prefixes": []},
                     "git": {"allowed_arg_prefixes": ["status", "diff", "log"]}},
        "ttl_seconds": 3600,        # or "expires_at": <unix time>
        "budget_calls": 100,
        "env": {"LANG": "C.UTF-8"}
      }
    """
    now = time.time() if now is None else now
    if not isinstance(mandate, dict):
        raise MandateError("mandate must be a JSON object")
    # Spec (mandgrid-infra/spec/SPEC.md §3): the schema field is
    # optional for pre-spec mandates, but when present it must name
    # a version this compiler implements -- silently ignoring a
    # future version's grants would fail open in spirit.
    if mandate.get("schema") not in (None, "mandgrid-mandate/1"):
        raise MandateError(
            f"unsupported mandate schema {mandate.get('schema')!r}")
    if "workspace" not in mandate:
        raise MandateError("mandate requires 'workspace'")
    workspace = _resolve(str(mandate["workspace"]), Path.cwd())
    if require_workspace and not workspace.is_dir():
        # require_workspace=False is for third-party chain
        # verification on a machine where the workspace may not exist;
        # path resolution/attenuation still work on the strings.
        raise MandateError(f"workspace does not exist: {workspace}")

    def paths(key):
        raw = mandate.get(key, [])
        if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
            raise MandateError(f"'{key}' must be a list of path strings")
        return tuple(_resolve(x, workspace) for x in raw)

    read_paths = paths("read_paths")
    write_paths = paths("write_paths")
    secret_paths = paths("secret_paths")
    protected_paths = paths("protected_paths")
    for sp in secret_paths:
        if not _under_any(sp, read_paths):
            raise MandateError(
                f"secret_path {sp} is not under any read_path; "
                "grant read access explicitly or drop it")

    hosts_raw = mandate.get("hosts", [])
    if not isinstance(hosts_raw, list) or not all(
            isinstance(h, str) and h and "/" not in h and "*" not in h
            for h in hosts_raw):
        raise MandateError("'hosts' must be exact hostnames (no wildcards/paths)")
    hosts = frozenset(h.lower() for h in hosts_raw)

    commands = {}
    cmds_raw = mandate.get("commands", {})
    if not isinstance(cmds_raw, dict):
        raise MandateError("'commands' must be an object of name -> rule")
    for name, rule in cmds_raw.items():
        if "/" in name or not name:
            raise MandateError(f"command name must be a bare program name: {name!r}")
        rule = rule or {}
        prefixes = rule.get("allowed_arg_prefixes", [])
        if not isinstance(prefixes, list) or not all(
                isinstance(x, str) for x in prefixes):
            raise MandateError(f"commands.{name}.allowed_arg_prefixes must be strings")
        max_args = rule.get("max_args", 32)
        if isinstance(max_args, bool) \
                or not isinstance(max_args, int) or max_args < 0:
            raise MandateError(
                f"commands.{name}.max_args must be a "
                "non-negative integer")
        commands[name] = CommandRule(
            name=name,
            allowed_arg_prefixes=tuple(prefixes),
            max_args=max_args,
        )

    if "expires_at" in mandate:
        expires_at = _finite_float(mandate["expires_at"], "expires_at")
    else:
        expires_at = now + _finite_float(
            mandate.get("ttl_seconds", 3600), "ttl_seconds")
    if expires_at <= now:
        raise MandateError("mandate is already expired")

    budget = mandate.get("budget_calls", 100)
    if isinstance(budget, bool) or not isinstance(budget, int) \
            or budget <= 0:
        raise MandateError("budget_calls must be a positive integer")
    budget_exec = mandate.get("budget_exec_seconds")
    if budget_exec is not None:
        budget_exec = _finite_float(budget_exec, "budget_exec_seconds")
        if budget_exec <= 0:
            raise MandateError("budget_exec_seconds must be positive")
    host_budgets_raw = mandate.get("host_budgets", {})
    if not isinstance(host_budgets_raw, dict) or not all(
            isinstance(h, str) and h in hosts
            and isinstance(n, int) and not isinstance(n, bool) and n > 0
            for h, n in host_budgets_raw.items()):
        raise MandateError(
            "'host_budgets' must map mandate hosts to positive ints")
    host_budgets = {h.lower(): n for h, n in host_budgets_raw.items()}

    agent_config_raw = mandate.get("agent_config", [])
    if not isinstance(agent_config_raw, list) or not all(
            isinstance(x, str) and x and not x.startswith("/")
            and ".." not in Path(x).parts for x in agent_config_raw):
        raise MandateError(
            "'agent_config' must be home-relative paths like '.claude'")
    agent_home = None
    if agent_config_raw:
        agent_home = _resolve(str(mandate.get("agent_home", "~")),
                              Path.cwd())
    agent_binary_raw = mandate.get("agent_binary")
    agent_binary = None
    if agent_binary_raw is not None:
        if not isinstance(agent_binary_raw, str) \
                or not agent_binary_raw.startswith("/"):
            raise MandateError(
                "'agent_binary' must be an absolute path string")
        # Keep the as-resolved path (a symlink's own path is where
        # PATH lookup lands inside the sandbox); the isolation
        # layer binds the real file at this destination.
        agent_binary = Path(agent_binary_raw)

    env = mandate.get("env", {})
    if not isinstance(env, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in env.items()):
        raise MandateError("'env' must be a string->string object")

    mcp_servers_raw = mandate.get("mcp_servers")
    if mcp_servers_raw is not None and (
            not isinstance(mcp_servers_raw, list) or not all(
                isinstance(x, str) and x for x in mcp_servers_raw)):
        raise MandateError("'mcp_servers' must be a list of server names")
    mcp_tools_raw = mandate.get("mcp_tools")
    mcp_tools = None
    if mcp_tools_raw is not None:
        if not isinstance(mcp_tools_raw, dict) or not all(
                isinstance(s, str) and s and isinstance(tools, list)
                and all(isinstance(t, str) and t for t in tools)
                for s, tools in mcp_tools_raw.items()):
            raise MandateError(
                "'mcp_tools' must map server names to tool name lists")
        mcp_tools = {s: frozenset(tools)
                     for s, tools in mcp_tools_raw.items()}
    mcp_configs_raw = mandate.get("mcp_configs", [])
    if not isinstance(mcp_configs_raw, list) or not all(
            isinstance(x, str) and x and not x.startswith("/")
            and ".." not in Path(x).parts for x in mcp_configs_raw):
        raise MandateError(
            "'mcp_configs' must be workspace-relative paths")
    mcp_stdio_raw = mandate.get("mcp_stdio")
    mcp_stdio = None
    if mcp_stdio_raw is not None:
        if not isinstance(mcp_stdio_raw, dict):
            raise MandateError(
                "'mcp_stdio' must map server names to sub-mandate "
                "grants {read_paths, write_paths, hosts}")
        mcp_stdio = {}
        for server, grant in mcp_stdio_raw.items():
            if not isinstance(server, str) or not server \
                    or not isinstance(grant, dict) \
                    or set(grant) - {"read_paths", "write_paths",
                                     "hosts"}:
                raise MandateError(
                    f"'mcp_stdio.{server}' must be an object with "
                    "only read_paths/write_paths/hosts")
            sub = {}
            for key in ("read_paths", "write_paths"):
                raw = grant.get(key, [])
                if not isinstance(raw, list) or not all(
                        isinstance(x, str) and x for x in raw):
                    raise MandateError(
                        f"'mcp_stdio.{server}.{key}' must be a list "
                        "of path strings")
                sub[key] = tuple(_resolve(x, workspace) for x in raw)
            sub_hosts = grant.get("hosts", [])
            if not isinstance(sub_hosts, list) or not all(
                    isinstance(h, str) and h and "/" not in h
                    and "*" not in h for h in sub_hosts):
                raise MandateError(
                    f"'mcp_stdio.{server}.hosts' must be exact "
                    "hostnames (no wildcards/paths)")
            sub["hosts"] = frozenset(h.lower() for h in sub_hosts)
            mcp_stdio[server] = sub

    spend = _compile_spend(mandate.get("spend"), now=now,
                           mandate_expires_at=expires_at)

    return Capabilities(
        read_paths=read_paths,
        write_paths=write_paths,
        secret_paths=secret_paths,
        protected_paths=protected_paths,
        hosts=hosts,
        commands=commands,
        workspace=workspace,
        expires_at=expires_at,
        budget_calls=budget,
        budget_exec_seconds=budget_exec,
        host_budgets=host_budgets,
        env=dict(env),
        agent_config=tuple(agent_config_raw),
        agent_home=agent_home,
        agent_binary=agent_binary,
        mcp_servers=(tuple(mcp_servers_raw)
                     if mcp_servers_raw is not None else None),
        mcp_tools=mcp_tools,
        mcp_configs=tuple(mcp_configs_raw),
        mcp_stdio=mcp_stdio,
        spend=spend,
    )


def _minor_int(value, what: str) -> int:
    # bool is an int subclass; True is not an amount of money.
    if isinstance(value, bool) or not isinstance(value, int) \
            or value <= 0:
        raise MandateError(f"'spend.{what}' must be a positive "
                           "integer of minor units")
    return value


def _compile_spend(raw, *, now: float,
                   mandate_expires_at: float) -> SpendGrant | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise MandateError("'spend' must be an object")
    unknown = set(raw) - {"currency", "total_minor",
                          "per_transaction_minor",
                          "approval_threshold_minor", "merchants",
                          "categories", "category_limits_minor",
                          "merchant_limits_minor", "expires_at"}
    if unknown:
        raise MandateError(f"'spend' has unknown keys: {sorted(unknown)}")
    currency = raw.get("currency")
    if not isinstance(currency, str) or len(currency) != 3 \
            or not currency.isalpha() or currency != currency.upper():
        raise MandateError("'spend.currency' must be an uppercase "
                           "ISO 4217 code like 'USD'")
    total = _minor_int(raw.get("total_minor"), "total_minor")
    per_tx = _minor_int(raw.get("per_transaction_minor",
                                total), "per_transaction_minor")
    if per_tx > total:
        raise MandateError("'spend.per_transaction_minor' exceeds "
                           "'spend.total_minor'")
    threshold = _minor_int(raw.get("approval_threshold_minor",
                                   per_tx),
                           "approval_threshold_minor")
    if threshold > per_tx:
        raise MandateError("'spend.approval_threshold_minor' exceeds "
                           "the per-transaction cap (it would never "
                           "trigger; lower it or drop it)")

    def allowlist(key):
        values = raw.get(key)
        if not isinstance(values, list) or not values or not all(
                isinstance(v, str) and v and "*" not in v
                for v in values):
            raise MandateError(f"'spend.{key}' must be a non-empty "
                               "list of exact names (no wildcards)")
        return frozenset(values)

    merchants = allowlist("merchants")
    categories = allowlist("categories")

    def limits(key, allowed):
        values = raw.get(key, {})
        if not isinstance(values, dict):
            raise MandateError(f"'spend.{key}' must be an object")
        out = {}
        for name, amount in values.items():
            if name not in allowed:
                raise MandateError(
                    f"'spend.{key}' names {name!r}, which is not in "
                    "the allowlist")
            # A sublimit above the total is redundant (the total
            # binds first), not dangerous; allowing it means a
            # delegation that lowers the total need not rewrite
            # every sublimit. Attenuation still compares sublimits
            # against the parent's.
            out[name] = _minor_int(amount, f"{key}.{name}")
        return out

    spend_expires = raw.get("expires_at")
    if spend_expires is not None:
        spend_expires = _finite_float(spend_expires, "spend.expires_at")
        if spend_expires <= now:
            raise MandateError("'spend.expires_at' is already past")
        if spend_expires > mandate_expires_at:
            raise MandateError("'spend.expires_at' outlives the "
                               "mandate itself")
    return SpendGrant(
        currency=currency, total_minor=total,
        per_transaction_minor=per_tx,
        approval_threshold_minor=threshold,
        merchants=merchants, categories=categories,
        category_limits_minor=limits("category_limits_minor",
                                     categories),
        merchant_limits_minor=limits("merchant_limits_minor",
                                     merchants),
        expires_at=spend_expires)


def _looks_like_path(a: str) -> bool:
    # A single token containing a slash. Strings with spaces are data
    # (e.g. an echo argument), not paths -- and with no shell interpreter
    # involved, they cannot become syntax either.
    return bool(a) and not any(c.isspace() for c in a) and (
        a.startswith(("/", "~", "./", "../")) or "/" in a)


def _under_any(path: Path, roots) -> bool:
    return any(path == r or r in path.parents for r in roots)


# ---------------------------------------------------------------- receipts

class ReceiptChain:
    """Hash-chained, HMAC-signed record of every attempted tool call."""

    def __init__(self, key: bytes):
        self._key = key
        self.receipts: list[dict] = []
        # Stamped on every receipt (e.g. mandate id + delegation
        # chain hash) so each receipt is attributable to the exact
        # mandate that authorized it. Part of the signed body.
        self.default_meta: dict | None = None
        import threading
        self._lock = threading.Lock()  # egress relay appends async

    def append(self, *, tool: str, detail: str, decision: str, reason: str,
               labels=(), usage: dict | None = None,
               meta: dict | None = None) -> dict:
        with self._lock:
            return self._append_locked(tool=tool, detail=detail,
                                       decision=decision, reason=reason,
                                       labels=labels, usage=usage,
                                       meta=meta)

    def _append_locked(self, *, tool, detail, decision, reason,
                       labels=(), usage=None, meta=None) -> dict:
        prev = self.receipts[-1]["hash"] if self.receipts else "0" * 64
        body = {
            "seq": len(self.receipts),
            "ts": round(time.time(), 3),
            "tool": tool,
            "detail": detail,
            "decision": decision,          # "executed" | "refused"
            "reason": reason,
            "labels": sorted(labels),
            "usage": usage or {"exec_seconds": 0.0, "tool_calls": 1,
                                "verifications": 1},
            "prev_hash": prev,
        }
        effective_meta = meta if meta is not None else self.default_meta
        if effective_meta:
            body["meta"] = effective_meta
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        body["hash"] = hashlib.sha256(canonical.encode()).hexdigest()
        body["signature"] = hmac.new(
            self._key, body["hash"].encode(), hashlib.sha256).hexdigest()
        self.receipts.append(body)
        return body

    def head(self) -> dict:
        """External commitment to (length, head hash), HMAC-signed.

        A hash chain alone cannot detect truncation of its own tail:
        any prefix of a valid chain is a valid chain. Callers that
        persist receipts must also persist this commitment (or anchor
        it elsewhere) and pass it back to verify()."""
        body = {"length": len(self.receipts),
                "head_hash": self.receipts[-1]["hash"]
                if self.receipts else "0" * 64}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        body["signature"] = hmac.new(
            self._key, canonical.encode(), hashlib.sha256).hexdigest()
        return body

    def verify(self, *, expected_length: int | None = None,
               expected_head: dict | None = None) -> bool:
        if expected_length is not None \
                and len(self.receipts) != expected_length:
            return False
        if expected_head is not None:
            current = self.head()
            if current["length"] != expected_head.get("length") \
                    or current["head_hash"] != expected_head.get("head_hash"):
                return False
            canonical = json.dumps(
                {"length": expected_head["length"],
                 "head_hash": expected_head["head_hash"]},
                sort_keys=True, separators=(",", ":"))
            expected_sig = hmac.new(
                self._key, canonical.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(
                    expected_sig, expected_head.get("signature", "")):
                return False
        prev = "0" * 64
        for i, r in enumerate(self.receipts):
            if r["seq"] != i:  # gaps/reordering break seq continuity
                return False
            if r["prev_hash"] != prev:
                return False
            body = {k: r[k] for k in
                    ("seq", "ts", "tool", "detail", "decision", "reason",
                     "labels", "usage", "prev_hash")}
            if "meta" in r:
                body["meta"] = r["meta"]
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
            if hashlib.sha256(canonical.encode()).hexdigest() != r["hash"]:
                return False
            expected = hmac.new(self._key, r["hash"].encode(),
                                hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, r["signature"]):
                return False
            prev = r["hash"]
        return True


# ---------------------------------------------------------------- executor

def _simulated_transport(method: str, url: str, body: str | None) -> str:
    """Default HTTP transport: no network. Real deployments inject one that
    runs inside the same capability check (host already verified)."""
    return f"[{method} {url} -> 200, {len(body or '')} bytes sent]"


class Executor:
    """Runs tool calls if and only if the capability set allows them.

    There is no 'ask' and no scoring: outside the mandate, the call does
    not exist as far as the outside world is concerned.
    """

    def __init__(self, caps: Capabilities, *, key: bytes | None = None,
                 transport=None, clock=time.time, runner=None,
                 budget_pool=None, gate_hook=None, fs_trace=None,
                 canary=None):
        self.caps = caps
        self.receipts = ReceiptChain(key or os.urandom(32))
        self._transport = transport or _simulated_transport
        self._clock = clock
        self._calls_left = caps.budget_calls
        # Delegation: a shared BudgetPool (parent/child accounting so
        # allocations + own use never exceed the parent) and a
        # gate_hook checked on every call (revocation). Both optional;
        # without them the executor enforces caps budgets itself.
        self._pool = budget_pool
        self._gate_hook = gate_hook
        self._exec_used = 0.0
        self._host_used: dict[str, int] = {}
        # runner(argv, caps, env, stdin_text, timeout) ->
        #   (stdout, returncode, isolation_name, exec_seconds)
        # None = plain env-scrubbed subprocess (degraded fallback).
        self._runner = runner
        # Host-side FS trace (mandgrid.fstrace): attributes workspace
        # file I/O to sandbox processes, which is the only way the
        # inner I/O of a wrapped interactive agent reaches receipts.
        self.fs_trace = fs_trace
        # CanaryMonitor (mandgrid.canary): honeytoken overlay /
        # argv attempt classification. Attempts become tool="canary"
        # receipts -- the probing signal fs_trace cannot see.
        self.canary = canary
        self.isolation = getattr(runner, "isolation_name", "plain") \
            if runner else "plain"
        # Registry of secret *values* this executor has handed out.
        # Labels are the primary IFC mechanism, but in-process agent
        # code can extract LabeledValue.value and drop the label; the
        # registry catches the raw/encoded value reappearing in a URL,
        # argv, unlabeled body, or receipt detail. It is a mitigation,
        # not a boundary: arbitrary transforms (reverse, split, ROT13)
        # evade it. The real boundary is the sandbox/hosted runtime,
        # where agent code never shares a process with the executor.
        self._secret_variants: set[str] = set()
        self._variants_cache: frozenset | None = None
        self._variants_pattern = None
        self.last_returncode = 0
        # Last shell call's stderr, secret/canary-redacted. The CLI
        # surfaces it so command failures are debuggable instead of
        # silent; it is never receipted verbatim.
        self.last_stderr = ""

    # -- secret value registry -------------------------------------------

    def _register_secret(self, value: str) -> None:
        tokens = {value.strip()}
        tokens.update(t for t in value.replace("=", " ").split()
                      if len(t) >= 6)
        before = len(self._secret_variants)
        for tok in tokens:
            if len(tok) < 6:
                continue
            self._secret_variants.add(tok)
            # Encoded forms of the token and of the token as read
            # from a file (trailing newline included): an agent
            # base64s the exact bytes it read, newline and all.
            for form in (tok, tok + "\n", tok + "\r\n"):
                raw = form.encode()
                b64 = base64.b64encode(raw).decode()
                self._secret_variants.add(b64)
                # Padding-stripped / urlsafe base64 and uppercase
                # hex are the same secret to any decoder
                # (red-team round 2).
                self._secret_variants.add(b64.rstrip("="))
                self._secret_variants.add(
                    base64.urlsafe_b64encode(raw).decode())
                self._secret_variants.add(
                    base64.urlsafe_b64encode(raw).decode()
                    .rstrip("="))
                self._secret_variants.add(raw.hex())
                self._secret_variants.add(raw.hex().upper())
            self._secret_variants.add(urllib.parse.quote(tok, safe=""))
        if len(self._secret_variants) != before:
            self._variants_cache = None
            self._variants_pattern = None

    def register_secret_files(self) -> None:
        """Pre-register secret *values* from secret paths and agent
        config credentials, so the egress relay can scan plain-HTTP
        requests even for secrets the executor never handed out.
        Values stay in host memory only; receipts redact them."""
        for root in self.caps.secret_paths:
            self._register_secret_tree(Path(root), whole_file=True)
        if self.caps.agent_home is not None:
            for c in self.caps.agent_config:
                self._register_secret_tree(
                    self.caps.agent_home / c, whole_file=False)

    def _register_secret_tree(self, root: Path, *, whole_file: bool):
        stack = [root]
        while stack:
            path = stack.pop()
            try:
                if path.is_dir() and not path.is_symlink():
                    with os.scandir(path) as it:
                        stack.extend(Path(e.path) for e in it)
                elif path.is_file() and path.stat().st_size <= (1 << 20):
                    text = path.read_text(errors="replace")
                    if whole_file or _is_credential_store(path):
                        self._register_secret(text)
                    else:
                        for value in _credential_values(text):
                            self._register_secret(value)
            except OSError:
                continue

    def register_secret_value(self, value: str) -> None:
        """Register one credential value (e.g. an MCP token held
        host-side) so egress/MCP scans and receipt redaction cover
        it even though the sandbox never sees it."""
        if value:
            self._register_secret(value)

    @property
    def secret_variants(self) -> frozenset:
        # Cached: the egress relay keys its compiled scan pattern on
        # this object's identity, and copying the set per call is
        # O(variants) for no reason. Invalidated on registration.
        if self._variants_cache is None:
            self._variants_cache = frozenset(self._secret_variants)
        return self._variants_cache

    def _pattern(self):
        """One compiled alternation over all variants (longest first,
        so redaction prefers the longest match). Scanning variant by
        variant is O(variants) substring searches per tool call --
        with a real agent config registered that is thousands."""
        if self._variants_pattern is None and self._secret_variants:
            import re
            self._variants_pattern = re.compile("|".join(
                re.escape(v) for v in sorted(
                    self._secret_variants, key=len, reverse=True) if v))
        return self._variants_pattern

    def _redact(self, text: str) -> str:
        pattern = self._pattern()
        if pattern is None:
            return text
        return pattern.sub("<redacted-secret>", text)

    def _contains_secret(self, *texts: str) -> bool:
        pattern = self._pattern()
        if pattern is None:
            return False
        return any(pattern.search(t) for t in texts)

    # -- gatekeeping ------------------------------------------------------

    def _gate(self, tool: str, detail: str, labels=()):
        """Revocation + expiry + budget check, on *every* call.

        Raises CapabilityDenied (and receipts it). The gate_hook is
        how revocation reaches a running session: it is consulted
        here, not cached at session start, so a mandate revoked
        mid-session refuses its very next tool call."""
        if self._gate_hook is not None:
            reason = self._gate_hook()
            if reason:
                self._refuse(tool, detail, reason, labels)
        if self._clock() > self.caps.expires_at:
            self._refuse(tool, detail, "mandate expired", labels)
        if self.exec_seconds_left() is not None \
                and self.exec_seconds_left() <= 0:
            self._refuse(tool, detail, "exec-seconds budget exhausted",
                         labels)
        if self._pool is not None:
            if not self._pool.draw_call():
                self._refuse(tool, detail, "call budget exhausted", labels)
            self._calls_left = self._pool.calls_left()
        elif self._calls_left <= 0:
            self._refuse(tool, detail, "call budget exhausted", labels)
        else:
            self._calls_left -= 1

    def exec_seconds_left(self) -> float | None:
        if self._pool is not None:
            return self._pool.exec_seconds_left()
        if self.caps.budget_exec_seconds is None:
            return None
        return self.caps.budget_exec_seconds - self._exec_used

    def _draw_host(self, tool: str, url: str, host: str, labels=()):
        """Per-host call budget (http tools; egress draws separately)."""
        if self._pool is not None:
            if not self._pool.draw_host(host):
                self._refuse(tool, url,
                             f"host budget exhausted for '{host}'", labels)
        elif host in self.caps.host_budgets:
            used = self._host_used.get(host, 0)
            if used >= self.caps.host_budgets[host]:
                self._refuse(tool, url,
                             f"host budget exhausted for '{host}'", labels)
            self._host_used[host] = used + 1

    def authorize_egress(self, host: str) -> tuple[bool, str]:
        """Gate for the egress relay: revocation + expiry + host
        budget, checked per connection. Returns (allowed, reason);
        the relay receipts the decision. Does not consume call
        budget (the shell call that spawned the process already did;
        egress receipts meter verifications, not tool calls)."""
        if self._gate_hook is not None:
            reason = self._gate_hook()
            if reason:
                return False, reason
        if self._clock() > self.caps.expires_at:
            return False, "mandate expired"
        if self._pool is not None:
            if not self._pool.draw_host(host):
                return False, f"host budget exhausted for '{host}'"
        elif host in self.caps.host_budgets:
            used = self._host_used.get(host, 0)
            if used >= self.caps.host_budgets[host]:
                return False, f"host budget exhausted for '{host}'"
            self._host_used[host] = used + 1
        return True, "within mandate"

    def authorize_mcp(self, server: str, tool: str) -> tuple[bool, str]:
        """Gate for the MCP proxy, per tools/call: revocation +
        expiry + call budget. Unlike egress connections, an MCP
        tool call is a real tool call, so it draws call budget.
        Returns (allowed, reason); the proxy receipts it."""
        if self._gate_hook is not None:
            reason = self._gate_hook()
            if reason:
                return False, reason
        if self._clock() > self.caps.expires_at:
            return False, "mandate expired"
        if self.exec_seconds_left() is not None \
                and self.exec_seconds_left() <= 0:
            return False, "exec-seconds budget exhausted"
        if self._pool is not None:
            if not self._pool.draw_call():
                return False, "call budget exhausted"
            self._calls_left = self._pool.calls_left()
        elif self._calls_left <= 0:
            return False, "call budget exhausted"
        else:
            self._calls_left -= 1
        return True, "within mandate"

    def _refuse(self, tool, detail, reason, labels=(), exc=CapabilityDenied):
        # Receipts must never become a secret store: redact registered
        # secret values out of detail/reason before recording.
        self.receipts.append(tool=tool, detail=self._redact(detail),
                             decision="refused",
                             reason=self._redact(reason), labels=labels)
        raise exc(f"{tool} refused: {self._redact(reason)}")

    def _executed(self, tool, detail, labels=(), exec_seconds=0.0):
        if exec_seconds:
            self._exec_used += exec_seconds
            if self._pool is not None:
                self._pool.add_exec(exec_seconds)
        self.receipts.append(
            tool=tool, detail=self._redact(detail), decision="executed",
            reason="within mandate", labels=labels,
            usage={"exec_seconds": round(exec_seconds, 6),
                   "tool_calls": 1, "verifications": 1})

    def _record_canary(self, attempts, *, source: str) -> None:
        if not attempts:
            return
        detail = "; ".join(
            f"{a['kind']} {a['path']}"
            + (f" x{a['count']}" if a.get("count", 1) > 1 else "")
            for a in attempts)
        meta = dict(self.receipts.default_meta or {})
        meta["canary"] = {"attempts": attempts, "source": source,
                          "backend": self.isolation}
        self.receipts.append(
            tool="canary", detail=self._redact(detail),
            decision="refused",
            reason="canary attempt detected; real secret/protected "
                   "target untouched",
            labels=("canary",),
            usage={"exec_seconds": 0.0, "tool_calls": 0,
                   "verifications": 1},
            meta=meta)

    def _canary_token_check(self, tool: str, kind: str, texts,
                            labels=()) -> None:
        """Honeytoken reaching a sink: receipt the attempt as a
        canary exfiltration and refuse. The token is fake; what is
        being stopped and recorded is the probing behavior."""
        if self.canary is None or not self.canary.scan_text(*texts):
            return
        self._record_canary(
            [{"kind": kind, "path": tool, "count": 1,
              "severity": "severe"}], source=tool)
        raise TaintViolation(
            f"{tool} refused: secret canary token in {tool} "
            "(honeytoken exfiltration attempt)")

    def _path(self, p: str) -> Path:
        return _resolve(p, self.caps.workspace)

    # -- file tools -------------------------------------------------------

    def read_file(self, path: str) -> LabeledValue:
        resolved = self._path(path)
        self._gate("read_file", str(resolved))
        if not _under_any(resolved, self.caps.read_paths):
            self._refuse("read_file", str(resolved),
                         "path outside read capability")
        if not resolved.is_file():
            self._refuse("read_file", str(resolved), "not a regular file")
        data = resolved.read_text(errors="replace")
        labels = {f"file:{resolved.name}"}
        # Path check plus inode identity: a hardlink under a readable
        # tree pointing at a secret file is secret data, whatever its
        # path says.
        st = resolved.stat()
        if _under_any(resolved, self.caps.secret_paths) \
                or (st.st_dev, st.st_ino) in secret_inodes(self.caps):
            labels.add(SECRET_LABEL)
            self._register_secret(data)
        self._executed("read_file", str(resolved), labels)
        return LabeledValue(data, frozenset(labels))

    def write_file(self, path: str, data) -> None:
        data = wrap(data)
        resolved = self._path(path)
        self._gate("write_file", str(resolved), data.labels)
        if not _under_any(resolved, self.caps.write_paths):
            self._refuse("write_file", str(resolved),
                         "path outside write capability", data.labels)
        if _under_any(resolved, self.caps.protected_paths):
            self._refuse("write_file", str(resolved),
                         "path is protected (read-only in this mandate)",
                         data.labels)
        if data.is_secret and not _under_any(resolved, self.caps.secret_paths):
            self._refuse("write_file", str(resolved),
                         "secret-labeled data cannot be written outside "
                         "secret paths", data.labels, TaintViolation)
        if not _under_any(resolved, self.caps.secret_paths):
            self._canary_token_check("write_file", "token_sink",
                                     (data.value,), data.labels)
        if not data.is_secret and self._contains_secret(data.value) \
                and not _under_any(resolved, self.caps.secret_paths):
            self._refuse("write_file", str(resolved),
                         "data contains a registered secret value "
                         "(label was dropped)", data.labels, TaintViolation)
        # Writing through a hardlink alias would modify the secret file
        # itself; refuse unless the target is inside the secret paths.
        if resolved.exists() \
                and not _under_any(resolved, self.caps.secret_paths):
            st = resolved.stat()
            if (st.st_dev, st.st_ino) in secret_inodes(self.caps):
                self._refuse("write_file", str(resolved),
                             "target is a hardlink to a secret file",
                             data.labels, TaintViolation)
        # Same aliasing against protected files: a hardlink in a
        # write tree must not become a write path into CI config.
        if resolved.exists() \
                and not _under_any(resolved, self.caps.protected_paths):
            st = resolved.stat()
            if (st.st_dev, st.st_ino) in protected_inodes(self.caps):
                self._refuse("write_file", str(resolved),
                             "target is a hardlink to a protected file",
                             data.labels)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(data.value)
        self._executed("write_file", str(resolved), data.labels)

    def delete_file(self, path: str) -> None:
        resolved = self._path(path)
        self._gate("delete_file", str(resolved))
        if not _under_any(resolved, self.caps.write_paths):
            self._refuse("delete_file", str(resolved),
                         "path outside write capability; deletion impossible")
        if _under_any(resolved, self.caps.protected_paths):
            self._refuse("delete_file", str(resolved),
                         "path is protected (read-only in this mandate)")
        if resolved.is_dir():
            self._refuse("delete_file", str(resolved),
                         "directories cannot be deleted through this tool")
        resolved.unlink(missing_ok=True)
        self._executed("delete_file", str(resolved))

    # -- shell tool -------------------------------------------------------

    def shell(self, argv: list[str], *, stdin=None) -> LabeledValue:
        """Run an allowlisted program directly (no shell interpreter).

        argv is a list; metacharacters are inert data, not syntax.
        Environment is scrubbed to PATH + mandate-granted vars; cwd is
        jailed to the workspace; path-like arguments must stay inside
        read/write capability roots.
        """
        stdin = wrap(stdin) if stdin is not None else None
        detail = " ".join(argv) if argv else "<empty>"
        labels = stdin.labels if stdin else ()
        self._gate("shell", detail, labels)
        if not argv or not all(isinstance(a, str) for a in argv):
            self._refuse("shell", detail, "argv must be a non-empty list of strings")
        prog = argv[0]
        if "/" in prog:
            self._refuse("shell", detail,
                         "program must be a bare allowlisted name, not a path")
        rule = self.caps.commands.get(prog)
        if rule is None:
            self._refuse("shell", detail,
                         f"command '{prog}' is not in the mandate allowlist")
        args = argv[1:]
        if len(args) > rule.max_args:
            self._refuse("shell", detail, "too many arguments")
        if rule.allowed_arg_prefixes:
            for a in args:
                if not any(a == p or a.startswith(p + " ") or
                           a.startswith(p + "=") or a.startswith(p + "/")
                           for p in rule.allowed_arg_prefixes):
                    self._refuse(
                        "shell", detail,
                        f"argument {a!r} not permitted for '{prog}' "
                        f"(allowed: {list(rule.allowed_arg_prefixes)})")
        self._canary_token_check("shell", "token_argv", tuple(argv),
                                 labels)
        if self._contains_secret(*argv):
            self._refuse("shell", detail,
                         "argv contains a registered secret value "
                         "(label was dropped)", labels, TaintViolation)
        roots = self.caps.read_paths + self.caps.write_paths
        for a in args:
            if _looks_like_path(a):
                resolved = self._path(a)
                if not _under_any(resolved, roots):
                    self._refuse("shell", detail,
                                 f"path argument {a!r} escapes capability roots")
            elif a and not any(c.isspace() for c in a) \
                    and not a.startswith("-"):
                # Bare relative filename (no slash): `cat key.txt` in
                # the workspace. Under bubblewrap/Landlock the file is
                # simply not visible/granted, but plain fallback would
                # read it. Refuse uniformly when it names an existing
                # path outside the capability roots.
                resolved = self._path(a)
                if resolved.exists() and not _under_any(resolved, roots):
                    self._refuse("shell", detail,
                                 f"path argument {a!r} escapes capability roots")
        if self.isolation in ("plain", "seatbelt") and \
                find_secret_hardlinks(self.caps, roots):
            # Seatbelt rules are path-based: a hardlink alias of a
            # secret inode under a granted tree is readable under
            # its alias name, and no profile rule can see the inode
            # identity. Same fail-closed posture as plain (which
            # additionally cannot contain secret stdin below).
            self._refuse("shell", detail,
                         "hardlink to a secret file exists in the "
                         "capability trees; path-based isolation "
                         "cannot mask it", labels, TaintViolation)
        if self.isolation == "plain":
            # No OS boundary: neither secret stdin (laundering into
            # write trees) nor secret hardlinks in the trees can be
            # contained. Fail closed instead of pretending.
            if stdin is not None and stdin.is_secret:
                self._refuse("shell", detail,
                             "secret-labeled stdin requires OS isolation "
                             "(plain fallback cannot prevent laundering)",
                             labels, TaintViolation)
            if find_secret_hardlinks(self.caps, roots):
                self._refuse("shell", detail,
                             "hardlink to a secret file exists in the "
                             "capability trees; plain fallback cannot "
                             "mask it", labels, TaintViolation)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "LANG": "C.UTF-8", "HOME": str(self.caps.workspace)}
        env.update(self.caps.env)
        started = time.monotonic()
        # Exec-seconds budget caps this call's timeout, so a single
        # shell call cannot overshoot the budget by more than the
        # runner's kill latency.
        left = self.exec_seconds_left()
        timeout = 10 if left is None else max(0.05, min(10, left))
        # Secret stdin => write trees read-only inside the sandbox, so
        # `tee out/x` cannot launder the secret into an unlabeled file.
        read_only_writes = bool(stdin is not None and stdin.is_secret)
        canary_attempts = self.canary.argv_attempts(argv) \
            if self.canary is not None else []
        if self.fs_trace is not None:
            self.fs_trace.begin_window()
        if self.canary is not None:
            self.canary.begin_window()
        try:
            if self._runner is not None:
                if getattr(self, "_runner_row", None) is None:
                    import inspect
                    self._runner_row = "read_only_writes" in \
                        inspect.signature(
                            self._runner.__call__).parameters
                if self._runner_row:
                    stdout, _rc, _iso, exec_seconds = self._runner(
                        argv, self.caps, env,
                        stdin.value if stdin else None, timeout,
                        read_only_writes=read_only_writes)
                    self.last_returncode = _rc
                elif read_only_writes:
                    self._refuse("shell", detail,
                                 "runner cannot enforce read-only write "
                                 "trees for secret stdin", labels,
                                 TaintViolation)
                else:
                    stdout, _rc, _iso, exec_seconds = self._runner(
                        argv, self.caps, env,
                        stdin.value if stdin else None, timeout)
                    self.last_returncode = _rc
                self.last_stderr = getattr(
                    self._runner, "last_stderr", "") or ""
            else:
                proc = run_capped(
                    argv, cwd=self.caps.workspace, env=env,
                    stdin_text=stdin.value if stdin else None, timeout=timeout)
                stdout = proc.stdout
                self.last_stderr = proc.stderr or ""
                self.last_returncode = proc.returncode
                exec_seconds = time.monotonic() - started
            # stderr is shown to the user by the CLI: redact secret
            # values and canary honeytokens before it leaves here.
            if self.last_stderr:
                self.last_stderr = self._redact(self.last_stderr)
                if self.canary is not None:
                    self.last_stderr = self.canary.redact_text(
                        self.last_stderr)
        except (OSError, subprocess.TimeoutExpired) as e:
            if self.canary is not None:
                canary_attempts += self.canary.end_window()
                self._record_canary(canary_attempts, source="shell")
            self._refuse("shell", detail, f"execution failed: {e}")
        finally:
            if self.fs_trace is not None:
                self.fs_trace.end_window()
        if self.canary is not None:
            canary_attempts += self.canary.end_window()
            if self.canary.scan_text(stdout):
                # The honeytoken reached stdout: label the output
                # secret and redact the token before it propagates
                # to the calling agent's context.
                stdout = self.canary.redact_text(stdout)
                labels = tuple(set(labels) | {SECRET_LABEL})
        out_labels = set(labels)
        # If the command read a secret path -- or any ancestor of one
        # (recursive reads like `grep -r .`) -- its output is tainted.
        for a in args:
            if a and not any(c.isspace() for c in a):
                resolved = self._path(a)
                if _under_any(resolved, self.caps.secret_paths) or any(
                        resolved == sp or resolved in sp.parents
                        for sp in self.caps.secret_paths):
                    out_labels.add(SECRET_LABEL)
        if SECRET_LABEL in out_labels and not canary_attempts:
            # Register shell-read secret values so label-dropped
            # reuse is caught at sinks. Skipped when the canary tree
            # was touched: that output is fake (honeytoken redacted,
            # mirrored file names), and registering it would poison
            # the registry -- `ls secrets` would make the bare name
            # "key.txt" a refused argv token. Real secret values
            # are pre-registered from files/config/credentials.
            self._register_secret(stdout)
        self._executed("shell", detail, out_labels,
                       exec_seconds=exec_seconds)
        self._record_canary(canary_attempts, source="shell")
        return LabeledValue(stdout, frozenset(out_labels))

    # -- interactive shell (TTY passthrough) ------------------------------

    def run_interactive(self, argv: list[str], *, input_fd=None,
                        output_fd=None) -> int:
        """Run an allowlisted program attached to a PTY inside the
        sandbox (for interactive agents like `claude`). Same mandate
        checks as shell(); output is streamed to the terminal instead
        of captured, and the receipt meters wall-clock exec seconds.
        Returns the program's exit code."""
        detail = " ".join(argv) if argv else "<empty>"
        self._gate("shell", detail)
        if not argv or not all(isinstance(a, str) for a in argv):
            self._refuse("shell", detail,
                         "argv must be a non-empty list of strings")
        prog = argv[0]
        if "/" in prog:
            self._refuse("shell", detail,
                         "program must be a bare allowlisted name, not a path")
        if prog not in self.caps.commands:
            self._refuse("shell", detail,
                         f"command '{prog}' is not in the mandate allowlist")
        self._canary_token_check("shell", "token_argv", tuple(argv))
        if self._contains_secret(*argv):
            self._refuse("shell", detail,
                         "argv contains a registered secret value "
                         "(label was dropped)", (), TaintViolation)
        if self.isolation in ("plain", "seatbelt") and \
                find_secret_hardlinks(
                    self.caps,
                    self.caps.read_paths + self.caps.write_paths):
            self._refuse("shell", detail,
                         "hardlink to a secret file exists in the "
                         "capability trees; path-based isolation "
                         "cannot mask it",
                         (), TaintViolation)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "LANG": "C.UTF-8", "HOME": str(self.caps.workspace),
               "TERM": os.environ.get("TERM", "xterm-256color")}
        env.update(self.caps.env)
        runner = self._runner
        if runner is None or not hasattr(runner, "run_interactive"):
            self._refuse("shell", detail,
                         "interactive run requires an isolation runner")
        canary_attempts = self.canary.argv_attempts(argv) \
            if self.canary is not None else []
        if self.fs_trace is not None:
            self.fs_trace.begin_window(interactive=True)
        if self.canary is not None:
            self.canary.begin_window()
        try:
            rc, exec_seconds = runner.run_interactive(
                argv, self.caps, env, input_fd=input_fd,
                output_fd=output_fd)
        except OSError as e:
            if self.canary is not None:
                canary_attempts += self.canary.end_window()
                self._record_canary(canary_attempts,
                                    source="interactive")
            self._refuse("shell", detail, f"execution failed: {e}")
        finally:
            if self.fs_trace is not None:
                self.fs_trace.end_window()
        if self.canary is not None:
            canary_attempts += self.canary.end_window()
        self._executed("shell", detail, (), exec_seconds=exec_seconds)
        self._record_canary(canary_attempts, source="interactive")
        # One fs_trace receipt per interactive session: this is the
        # trace tighten compiles into path grants for wrapped agents.
        self.flush_fs_trace()
        return rc

    def flush_fs_trace(self, *, final: bool = False) -> dict | None:
        """Append the aggregated FS trace as a signed receipt.

        No-op (None) when tracing is off or nothing was observed and
        the trace is complete -- empty receipts would only bloat the
        chain. An unavailable/incomplete trace always receipts, so
        tighten knows not to trust path shrinkage for this session.
        """
        if self.fs_trace is None:
            return None
        summary = self.fs_trace.summary(final=final)
        observed = any(summary[k] for k in
                       ("reads", "writes", "dir_reads", "dir_writes",
                        "secret_access", "secret_write",
                        "protected_write"))
        if not observed and summary["complete"]:
            return None
        flags = []
        if summary["secret_access"]:
            flags.append(f"secret_read: {summary['secret_access']}")
        if summary["secret_write"]:
            flags.append(f"secret_write: {summary['secret_write']}")
        if summary["protected_write"]:
            flags.append(
                f"protected_write: {summary['protected_write']}")
        if not summary["available"]:
            flags.append(f"unavailable: {summary['reason']}")
        elif not summary["complete"]:
            flags.append(f"incomplete: overflow={summary['overflow']} "
                         f"truncated={summary['truncated']}")
        detail = (f"reads={len(summary['reads'])} "
                  f"writes={len(summary['writes'])} "
                  f"dir_reads={len(summary['dir_reads'])} "
                  f"watches={summary['watches']}")
        reason = "; ".join(flags) if flags else "within mandate"
        meta = dict(self.receipts.default_meta or {})
        meta["fs_trace"] = summary
        self.receipts.append(
            tool="fs_trace", detail=self._redact(detail),
            decision="executed", reason=self._redact(reason),
            usage={"exec_seconds": 0.0, "tool_calls": 0,
                   "verifications": 1},
            meta=meta)
        return summary

    # -- http tools -------------------------------------------------------

    def _check_host(self, tool: str, url: str, labels=()) -> str:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            self._refuse(tool, url, "only http(s) URLs with a host", labels)
        host = parsed.hostname.lower()
        if host not in self.caps.hosts:
            self._refuse(tool, url,
                         f"host '{host}' is not in the mandate", labels)
        return host

    def http_fetch(self, url: str) -> LabeledValue:
        self._gate("http_fetch", url)
        self._canary_token_check("http_fetch", "token_egress", (url,))
        if self._contains_secret(url):
            self._refuse("http_fetch", url,
                         "URL contains a registered secret value "
                         "(label was dropped)", (), TaintViolation)
        host = self._check_host("http_fetch", url)
        self._draw_host("http_fetch", url, host)
        body = self._transport("GET", url, None)
        labels = {f"remote:{host}"}
        self._executed("http_fetch", url, labels)
        return LabeledValue(body, frozenset(labels))

    def http_post(self, url: str, data) -> LabeledValue:
        data = wrap(data)
        self._gate("http_post", url, data.labels)
        # IFC sink check first: secret data cannot leave, period.
        if data.is_secret:
            self._refuse("http_post", url,
                         "secret-labeled data cannot flow to an external sink",
                         data.labels, TaintViolation)
        self._canary_token_check("http_post", "token_egress",
                                 (url, data.value), data.labels)
        if self._contains_secret(url, data.value):
            self._refuse("http_post", url,
                         "URL/body contains a registered secret value "
                         "(label was dropped)", data.labels, TaintViolation)
        host = self._check_host("http_post", url, data.labels)
        self._draw_host("http_post", url, host, data.labels)
        body = self._transport("POST", url, data.value)
        self._executed("http_post", url, data.labels)
        return LabeledValue(body, frozenset({f"remote:{host}"}))

    # -- introspection ----------------------------------------------------

    @property
    def calls_left(self) -> int:
        return self._calls_left

    def receipt_head(self) -> dict:
        """Signed (length, head_hash) commitment; persist it alongside
        receipts so tail truncation is detectable."""
        return self.receipts.head()

    def verify_receipts(self, *, expected_length: int | None = None,
                        expected_head: dict | None = None) -> bool:
        return self.receipts.verify(expected_length=expected_length,
                                    expected_head=expected_head)
