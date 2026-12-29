"""Developer SDK — Modal-style ergonomics, mandate-enforced execution.

    from mandgrid import Mandate, run

    mandate = Mandate(workspace=".", read=["src"], write=["out"],
                      secrets=["secrets"], hosts=["api.example.com"],
                      commands=["ls", "cat", "echo"])
    result = run(mandate, ["ls", "src"])
    print(result.stdout, result.usage, result.isolation)

Or a session for tool-style calls:

    with mandate.session() as s:
        key = s.read_file("secrets/deploy_key.txt")   # secret-labeled
        s.http_post("https://api.example.com/x", key) # TaintViolation
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .isolation import available_backends, best_runner
from .kernel import Executor, LabeledValue, compile_mandate
from .meter import UsageStore, aggregate
from .egress import EgressRelay
from .proxy import EgressProxy


@dataclass
class Result:
    stdout: str
    labels: frozenset
    isolation: str
    usage: dict
    receipt: dict

    @property
    def is_secret(self) -> bool:
        return "secret" in self.labels


class Mandate:
    """A mandate: what an agent may touch, compiled to capabilities."""

    def __init__(self, *, workspace=".", read=(), write=(), secrets=(),
                 hosts=(), commands=(), ttl_seconds=3600,
                 budget_calls=1000, env=None, agent_config=(),
                 agent_home=None, protected=(),
                 budget_exec_seconds=None, host_budgets=None,
                 mcp_servers=None, mcp_tools=None, mcp_configs=(),
                 mcp_stdio=None, spend=None):
        cmd_map = {}
        for c in commands:
            if isinstance(c, str):
                cmd_map[c] = {}
            else:  # (name, [allowed_arg_prefixes])
                cmd_map[c[0]] = {"allowed_arg_prefixes": list(c[1])}
        self.spec = {
            "workspace": str(workspace),
            "read_paths": list(read), "write_paths": list(write),
            "secret_paths": list(secrets), "hosts": list(hosts),
            "commands": cmd_map, "ttl_seconds": ttl_seconds,
            "budget_calls": budget_calls, "env": dict(env or {}),
            "agent_config": list(agent_config),
            "protected_paths": list(protected),
        }
        if budget_exec_seconds is not None:
            self.spec["budget_exec_seconds"] = budget_exec_seconds
        if host_budgets:
            self.spec["host_budgets"] = dict(host_budgets)
        if agent_home is not None:
            self.spec["agent_home"] = str(agent_home)
        if mcp_servers is not None:
            self.spec["mcp_servers"] = list(mcp_servers)
        if mcp_tools is not None:
            # A bare string is iterable-of-characters, not a tool
            # list; list("all") would silently mint 3 tool grants.
            for s, t in mcp_tools.items():
                if isinstance(t, (str, bytes)):
                    raise ValueError(
                        f"mcp_tools[{s!r}] must be a list of tool "
                        "names, not a string")
            self.spec["mcp_tools"] = {s: list(t)
                                      for s, t in mcp_tools.items()}
        if mcp_configs:
            self.spec["mcp_configs"] = list(mcp_configs)
        if mcp_stdio is not None:
            self.spec["mcp_stdio"] = {
                s: {k: list(v) for k, v in grant.items()}
                for s, grant in mcp_stdio.items()}
        if spend is not None:
            # Spending authority (mandgrid.commerce): currency,
            # total/per-transaction caps in minor units, merchant
            # and category allowlists, approval threshold.
            self.spec["spend"] = dict(spend)

    @classmethod
    def from_dict(cls, spec: dict) -> "Mandate":
        obj = cls.__new__(cls)
        obj.spec = dict(spec)
        return obj

    @classmethod
    def from_json(cls, path) -> "Mandate":
        return cls.from_dict(json.loads(Path(path).read_text()))

    def to_json(self, path) -> None:
        Path(path).write_text(json.dumps(self.spec, indent=2) + "\n")

    def compile(self):
        return compile_mandate(self.spec)

    def vm_config(self, **kw) -> dict:
        """This mandate compiled to a VM device configuration
        (mandgrid.vm): shares exclude secrets, no NIC, vsock
        egress/MCP relays. Signable for attestation."""
        from .vm import compile_vm_config
        return compile_vm_config(self.compile(), **kw)

    def vm_launch_plan(self, **kw) -> dict:
        from .vm import vm_launch_plan
        return vm_launch_plan(self.vm_config(), **kw)

    def issue(self, *, issuer, subject, registry=None):
        """Sign this mandate as a delegation-chain root.

        Returns a DelegatedMandate: ``.delegate(...)`` mints narrower
        child mandates for sub-agents, ``.session()`` runs under it
        with per-call revocation checks, ``.revoke(by=issuer)``
        kills the whole subtree from the next call."""
        from .delegation import issue_root
        return issue_root(self.spec, issuer=issuer, subject=subject,
                          registry=registry)

    def session(self, *, isolation: str | None = None,
                expose_secrets: bool = False, live_http: bool = False,
                usage_store: UsageStore | None = None,
                egress: bool = True, resolve_override=None,
                fs_trace: bool = True, canary: bool = True,
                snapshot: bool = False,
                auto_approve: bool = True) -> "Session":
        return Session(self, isolation=isolation,
                       expose_secrets=expose_secrets, live_http=live_http,
                       usage_store=usage_store, egress=egress,
                       resolve_override=resolve_override,
                       fs_trace=fs_trace, canary=canary, snapshot=snapshot,
                       auto_approve=auto_approve)


class Session:
    """One mandate-bound execution session with receipts + metering."""

    def __init__(self, mandate: Mandate | None = None, *, isolation=None,
                 expose_secrets=False, live_http=False, usage_store=None,
                 egress=True, resolve_override=None, delegated=None,
                 fs_trace=True, canary=True, snapshot=False,
                 auto_approve=True):
        # A delegated session runs under a signed chain link: budget
        # draws come from the shared pool (parent allocations bound
        # the total), revocation is checked on every call/egress,
        # and the genesis receipt embeds the full chain so a third
        # party can verify authority from receipts + root public key.
        self.delegated = delegated
        if delegated is not None:
            mandate = Mandate.from_dict(delegated.spec)
        self.caps = mandate.compile()
        if isolation == "vm":
            # VM-1: config compilation works, execution needs
            # KVM/HVF hardware. Fail explicitly at session start
            # rather than degrading to namespace isolation.
            from .vm import VmRunner
            VmRunner()._refuse()
        # Pre-run snapshot of the write roots: in-scope destruction
        # (agent deletes granted files) becomes recoverable via
        # `mandgrid undo` and visible in the receipt chain.
        # Secret/protected paths are never copied.
        self.snapshot = None
        self.workspace_diff = None
        if snapshot:
            from .snapshot import WorkspaceSnapshot
            self.snapshot = WorkspaceSnapshot(
                self.caps.workspace, self.caps.write_paths,
                exclude=(self.caps.secret_paths
                         + self.caps.protected_paths))
            self.snapshot.take()
        self.proxy = EgressProxy(self.caps, live=live_http)
        # Resolve the backend up front: the canary monitor's shape
        # (bind overlay vs argv classification) depends on it, and
        # its honeytokens must be registered before the egress/MCP
        # relays start scanning. Mirrors best_runner's selection,
        # including the macOS fail-closed rule.
        avail = available_backends()
        if isolation:
            if not avail.get(isolation):
                raise RuntimeError(
                    f"isolation backend {isolation!r} required but "
                    f"unavailable on this machine (available: {avail})")
            backend = isolation
        else:
            backend = next((b for b in ("bubblewrap", "seatbelt",
                                        "landlock") if avail.get(b)),
                           None)
            if backend is None:
                import sys as _sys
                if _sys.platform == "darwin":
                    raise RuntimeError(
                        "no OS isolation backend available on this "
                        "Mac (seatbelt probe failed). Refusing to "
                        "degrade silently to plain; pass "
                        "isolation='plain' explicitly if you accept "
                        "env-scrub-only execution.")
                backend = "plain"
        self._backend = backend
        from .canary import CanaryMonitor
        self.canary = CanaryMonitor(
            self.caps, backend=backend,
            expose_secrets=expose_secrets, enabled=canary)
        # Host-side FS trace: the inner file I/O of a wrapped agent
        # is invisible to tool receipts; inotify on the workspace is
        # how it reaches the trace tighten compiles. Degrades
        # gracefully (available=False) where inotify does not exist.
        self.fs_trace = None
        if fs_trace:
            from .fstrace import FsTrace
            self.fs_trace = FsTrace(
                self.caps.workspace,
                secret_paths=self.caps.secret_paths,
                protected_paths=self.caps.protected_paths,
                roots=(self.caps.read_paths + self.caps.write_paths
                       + self.caps.secret_paths
                       + self.caps.protected_paths)).start()
        self.executor = Executor(
            self.caps, transport=self.proxy.transport,
            budget_pool=delegated.pool if delegated else None,
            gate_hook=delegated._gate_reason if delegated else None,
            fs_trace=self.fs_trace, canary=self.canary)
        self.executor.isolation = backend
        self.executor.register_secret_files()
        for token in self.canary.tokens:
            self.executor.register_secret_value(token)
        if delegated is not None:
            self.executor.receipts.default_meta = {
                "mandate_id": delegated.mandate_id,
                "chain_hash": delegated.chain_hash,
                "depth": delegated.depth,
            }
            self.executor.receipts.append(
                tool="delegation",
                detail=f"mandate {delegated.mandate_id[:8]} "
                       f"depth {delegated.depth}",
                decision="executed", reason="chain issued",
                usage={"exec_seconds": 0.0, "tool_calls": 0,
                       "verifications": 1},
                meta={"mandate_id": delegated.mandate_id,
                      "chain_hash": delegated.chain_hash,
                      "depth": delegated.depth,
                      "chain": delegated.chain})
        # Host-side egress relay: sandbox shell processes reach only
        # mandate hosts, via proxy env + unix-socket forwarder.
        # Landlock gets none (fail closed, see mandgrid.egress).
        self.relay = None
        if egress and self.caps.hosts:
            self.relay = EgressRelay(
                self.caps,
                authorize=self.executor.authorize_egress,
                secret_variants=lambda: self.executor.secret_variants,
                canary_variants=lambda: tuple(
                    self.canary._token_variants),
                resolve_override=resolve_override,
                on_event=lambda ev: self.executor.receipts.append(
                    tool="egress", detail=ev["host"],
                    decision=ev["decision"], reason=ev["reason"],
                    usage={"exec_seconds": 0.0, "tool_calls": 0,
                           "verifications": 1})).start()
        # Host-side MCP proxy: servers declared in the workspace
        # MCP config are proxied so credentials (auth headers, env
        # API keys) never enter the sandbox; the agent sees a
        # sanitized config. Remote hosts must be mandate hosts.
        self.mcp_proxy = None
        mcp_config_paths = ()
        from .mcp import McpProxy, discover_mcp_servers
        mcp_servers = discover_mcp_servers(
            self.caps.workspace, self.caps.mcp_configs)
        if self.caps.mcp_servers is not None:
            mcp_servers = [s for s in mcp_servers
                           if s.name in self.caps.mcp_servers]
        if mcp_servers:
            for server in mcp_servers:
                for cred in server.credential_values():
                    self.executor.register_secret_value(cred)
            self.mcp_proxy = McpProxy(
                mcp_servers,
                allowed_tools=self.caps.mcp_tools,
                authorize=self.executor.authorize_mcp,
                secret_variants=lambda: self.executor.secret_variants,
                canary_variants=lambda: tuple(
                    self.canary._token_variants),
                resolve_override=resolve_override,
                workspace=self.caps.workspace,
                mandate_hosts=self.caps.hosts,
                parent_caps=self.caps,
                authorize_egress=self.executor.authorize_egress,
                on_event=lambda ev: self.executor.receipts.append(
                    tool="mcp", detail=ev["detail"],
                    decision=ev["decision"],
                    reason=self.executor._redact(ev["reason"]),
                    usage={"exec_seconds": 0.0,
                           "tool_calls": 1 if ev["tool_call"] else 0,
                           "verifications": 1})).start()
            config_rels = self.caps.mcp_configs or (".mcp.json",
                                                    "mcp.json")
            mcp_config_paths = tuple(
                str(self.caps.workspace / rel) for rel in config_rels
                if (self.caps.workspace / rel).exists())
        self.runner = best_runner(expose_secrets=expose_secrets,
                                  require=backend,
                                  egress_relay=self.relay,
                                  mcp_proxy=self.mcp_proxy,
                                  mcp_config_paths=mcp_config_paths,
                                  canary=self.canary,
                                  auto_approve=auto_approve)
        self.executor._runner = self.runner
        self.executor.isolation = self.runner.backend
        self.usage_store = usage_store

    @property
    def isolation(self) -> str:
        return self.runner.backend

    # tool surface (mirrors Executor) ----------------------------------
    def read_file(self, path) -> LabeledValue:
        return self.executor.read_file(path)

    def write_file(self, path, data) -> None:
        return self.executor.write_file(path, data)

    def delete_file(self, path) -> None:
        return self.executor.delete_file(path)

    def shell(self, argv, stdin=None) -> LabeledValue:
        return self.executor.shell(list(argv), stdin=stdin)

    def http_fetch(self, url) -> LabeledValue:
        return self.executor.http_fetch(url)

    def http_post(self, url, data) -> LabeledValue:
        return self.executor.http_post(url, data)

    def mcp_call(self, server: str, tool: str,
                 arguments=None) -> LabeledValue:
        """Call an MCP tool through the host-side proxy.

        The result is secret-labeled (`mcp:<server>` + `secret`)
        and registered in the secret-value registry: tool output is
        untrusted/sensitive by default, so it cannot flow to an
        external sink (http_post, MCP arguments, plain-HTTP egress,
        shell argv) even after the label is dropped. Use it inside
        the session (write to a secret path, compare, branch)."""
        if self.mcp_proxy is None:
            raise PermissionError(
                "no MCP servers in this mandate's config")
        text = self.mcp_proxy.call_tool(server, tool, arguments)
        self.executor.register_secret_value(text)
        return LabeledValue(
            text, frozenset({"secret", f"mcp:{server}"}))

    # accounting ---------------------------------------------------------
    @property
    def receipts(self):
        return self.executor.receipts.receipts

    def receipt_head(self) -> dict:
        return self.executor.receipt_head()

    def verify_receipts(self, *, expected_length=None,
                        expected_head=None) -> bool:
        return self.executor.verify_receipts(
            expected_length=expected_length, expected_head=expected_head)

    def receipt_checkpoint(self, *, signer, anchor_log=None,
                           prev_checkpoint=None, now=None) -> dict:
        """Ed25519 checkpoint over the current receipt chain.

        Third parties verify it (and the receipts up to its length)
        with only the signer's public key -- no HMAC key needed.
        ``signer`` should be the host-side executor identity, not a
        key the agent process holds. With ``anchor_log`` the
        checkpoint is also appended to the anchor log and returned
        with its countersignature. Metadata (mandate/chain/subject)
        is bound from the delegation chain when present."""
        from .anchor import make_checkpoint
        delegated = self.delegated
        checkpoint = make_checkpoint(
            self.receipts, signer=signer,
            subject_pk=delegated.subject_pk if delegated else None,
            mandate_id=delegated.mandate_id if delegated else None,
            chain_hash=delegated.chain_hash if delegated else None,
            root_issuer_pk=(delegated.chain[0]["issuer"]
                            if delegated else None),
            prev_checkpoint=prev_checkpoint, now=now)
        if anchor_log is not None:
            checkpoint = anchor_log.append(checkpoint, now=now)[
                "checkpoint"]
        return checkpoint

    def usage(self) -> dict:
        return aggregate(self.receipts)

    def flush_fs_trace(self, *, final: bool = False):
        return self.executor.flush_fs_trace(final=final)

    @property
    def canary_attempts(self) -> list:
        """All canary attempts receipted this session, flattened
        from the receipt chain (kind/path/count/severity)."""
        out = []
        for r in self.receipts:
            meta = (r.get("meta") or {}).get("canary") or {}
            out.extend(meta.get("attempts") or [])
        return out

    def close(self) -> dict:
        if self.snapshot is not None:
            self.workspace_diff = self.snapshot.compute_diff()
            d = self.workspace_diff
            self.executor.receipts.append(
                tool="workspace_diff",
                detail=f"snapshot {d['snapshot_id']}: "
                       f"+{len(d['added'])} ~{len(d['modified'])} "
                       f"-{len(d['deleted'])}",
                decision="executed",
                reason=("destructive change detected"
                        if d["destructive"] else "diff recorded"),
                usage={"exec_seconds": 0.0, "tool_calls": 0,
                       "verifications": 1},
                meta={"workspace_diff": {
                    "snapshot_id": d["snapshot_id"],
                    "added": d["added"][:100],
                    "modified": d["modified"][:100],
                    "deleted": d["deleted"][:100],
                    "important_deleted": d["important_deleted"][:100],
                    "destructive": d["destructive"],
                    "skipped_unrestorable": d["skipped"][:100]}})
        # Final FS-trace receipt (with snapshot-diff writes) lands
        # before metering/persistence so receipts.jsonl -- the trace
        # tighten reads -- always contains it.
        self.executor.flush_fs_trace(final=True)
        if self.fs_trace is not None:
            self.fs_trace.stop()
        if self.relay is not None:
            self.relay.stop()
            self.relay = None
        if self.mcp_proxy is not None:
            self.mcp_proxy.stop()
            self.mcp_proxy = None
        self.runner.cleanup()
        self.canary.cleanup()
        totals = self.usage()
        if self.usage_store is not None:
            self.usage_store.record(self.receipts,
                                    head=self.receipt_head())
        return totals

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def run(mandate: Mandate, argv, *, isolation: str | None = None,
        expose_secrets: bool = False, canary: bool = True) -> Result:
    """Run one command inside the mandate. Raises CapabilityDenied /
    TaintViolation if the call is outside it (nothing executed)."""
    with mandate.session(isolation=isolation,
                         expose_secrets=expose_secrets,
                         canary=canary) as s:
        out = s.shell(list(argv))
        return Result(stdout=out.value, labels=out.labels,
                      isolation=s.isolation, usage=s.usage(),
                      receipt=s.receipts[-1])
