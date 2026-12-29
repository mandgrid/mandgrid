"""Mandate delegation chains + revocation.

Multi-agent work needs a parent agent to hand a sub-agent (a skill, a
tool-using worker, another model) *less* authority than it holds --
never more -- and to take it back. Sandboxes don't have this layer;
they issue one box to one tenant. Mandgrid mandates are the unit, so
delegation is a mandate-to-mandate operation:

- ``issue_root(spec, issuer, subject)`` signs a root mandate.
- ``parent.delegate(child_spec, issuer=..., subject=...)`` creates a
  child mandate. Authority is monotone: every dimension (read/write/
  secret/protected paths, hosts, commands + arg prefixes, env,
  agent_config, expiry, call/exec/host budgets) must narrow or stay
  equal. A widening delegation is refused at creation time, and --
  because each link is Ed25519-signed -- a forged widening link fails
  third-party chain verification.
- Budgets split through a shared pool: allocations to children are
  reserved against the parent immediately, so children + parent's
  own use can never exceed the parent budget (calls, exec seconds,
  per-host calls).
- ``RevocationRegistry`` holds signed revocation records (in-memory
  and/or append-only JSONL file for cross-process propagation). A
  session checks it on *every* tool call and egress connection, so
  revoking a mandate (or any ancestor) refuses the running session's
  next call. Propagation is therefore one check, not a TTL.

Third-party verification: ``verify_chain(chain, trusted_root_pk)``
needs only public keys and the chain dicts (embedded in the session's
genesis receipt). It re-checks signatures, issuer/subject linkage,
attenuation at every step, and expiry monotonicity. Receipts
themselves stay HMAC-signed locally (fast, tamper-evident); the
*authority* chain is asymmetric and publicly verifiable. Anchoring
receipt heads externally remains future work.

Limits, honestly:
- Identity keys live on the host. If the parent agent process itself
  holds the issuer seed, a compromised parent can delegate anything
  within its own mandate (attenuation still bounds it) and revoke
  siblings. Hosted Mandgrid should hold issuer keys server-side.
- Revocation stops the *next* call/connection. It does not kill an
  already-running interactive shell process or an established TLS
  tunnel; those end at their own exit/close. Egress connections
  opened after revocation are refused.
- Pure-Python Ed25519 is not constant-time (see ed25519.py).
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path

from . import ed25519
from .kernel import Capabilities, MandateError, _under_any, compile_mandate


class DelegationError(MandateError):
    """A delegation/revocation that must not happen (widening, bad
    signature, budget over-allocation, wrong issuer, ...)."""


# ---------------------------------------------------------------- identity

class Identity:
    """An Ed25519 keypair naming an issuer or a subject agent."""

    def __init__(self, seed: bytes):
        if len(seed) != 32:
            raise DelegationError("identity seed must be 32 bytes")
        self._seed = seed
        self.public_key: bytes = ed25519.public_key(seed)

    @classmethod
    def generate(cls) -> "Identity":
        return cls(ed25519.generate_seed())

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> "Identity":
        return cls(bytes.fromhex(seed_hex))

    @property
    def seed_hex(self) -> str:
        return self._seed.hex()

    @property
    def public_key_hex(self) -> str:
        return self.public_key.hex()

    @property
    def id(self) -> str:
        """Short fingerprint for display/logs (not a security check)."""
        return hashlib.sha256(self.public_key).hexdigest()[:16]

    def sign(self, msg: bytes) -> bytes:
        return ed25519.sign(self._seed, msg)

    def __repr__(self):
        return f"Identity({self.id})"


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True,
                      separators=(",", ":")).encode()


# ---------------------------------------------------------------- budgets

class BudgetPool:
    """Shared budget accounting for a mandate and its descendants.

    Two enforcement shapes, both guaranteeing the parent budget is
    never exceeded in aggregate:

    - *Reserved split* (call budget always; exec-seconds / host
      budgets when explicitly allocated): the allocation is reserved
      against the parent at delegation time, so sum(child
      allocations) + parent's own consumption <= parent budget, and
      each child is guaranteed its share even under concurrency.
    - *Hierarchical cap* (exec/host when not explicitly allocated):
      the child carries a cap <= parent's, and its actual usage also
      draws the parent's counter (cgroup-style), so sum of actual
      usage across children + parent <= parent budget. Caps may sum
      above the parent; usage cannot.

    A child pool links to its parent, so grandchildren are bounded
    transitively by the root.
    """

    def __init__(self, *, calls: int, exec_seconds: float | None = None,
                 host_budgets: dict | None = None,
                 parent: "BudgetPool | None" = None,
                 exec_reserved_in_parent: bool = False,
                 hosts_reserved_in_parent: frozenset = frozenset()):
        self._lock = threading.Lock()
        self._calls_total = calls
        self._calls_used = 0
        self._calls_reserved = 0
        self._exec_total = exec_seconds
        self._exec_used = 0.0
        self._exec_reserved = 0.0
        self._host_total = dict(host_budgets or {})
        self._host_used: dict[str, int] = {}
        self._host_reserved: dict[str, int] = {}
        self._parent = parent
        self._exec_reserved_in_parent = exec_reserved_in_parent
        self._hosts_reserved_in_parent = hosts_reserved_in_parent

    # own consumption -------------------------------------------------
    def draw_call(self) -> bool:
        # Call allocations are reserved in the parent at delegation
        # time, so drawing only checks this pool.
        with self._lock:
            if self._calls_used + self._calls_reserved \
                    >= self._calls_total:
                return False
            self._calls_used += 1
            return True

    def calls_left(self) -> int:
        with self._lock:
            return max(0, self._calls_total - self._calls_used
                       - self._calls_reserved)

    def add_exec(self, seconds: float) -> None:
        with self._lock:
            self._exec_used += seconds
        if self._parent is not None \
                and not self._exec_reserved_in_parent:
            self._parent.add_exec(seconds)

    def exec_seconds_left(self) -> float | None:
        if self._exec_total is None:
            return None
        with self._lock:
            own = self._exec_total - self._exec_used \
                - self._exec_reserved
        if self._parent is not None \
                and not self._exec_reserved_in_parent:
            parent_left = self._parent.exec_seconds_left()
            if parent_left is not None:
                return min(own, parent_left)
        return own

    def draw_host(self, host: str) -> bool:
        with self._lock:
            total = self._host_total.get(host)
            if total is not None:
                used = self._host_used.get(host, 0) \
                    + self._host_reserved.get(host, 0)
                if used >= total:
                    return False
        # Hierarchical cap: also draw the parent unless this host's
        # allocation was reserved there at delegation time.
        if self._parent is not None \
                and host not in self._hosts_reserved_in_parent:
            if not self._parent.draw_host(host):
                return False
        with self._lock:
            self._host_used[host] = self._host_used.get(host, 0) + 1
            return True

    # delegation --------------------------------------------------------
    def allocate(self, *, calls: int,
                 exec_seconds: float | None = None,
                 host_budgets: dict | None = None,
                 reserve_exec: bool = False,
                 reserve_hosts: bool = False) -> "BudgetPool":
        """Create a child pool; raise if a reserved split exceeds us."""
        host_budgets = dict(host_budgets or {})
        with self._lock:
            if calls <= 0 or self._calls_used + self._calls_reserved \
                    + calls > self._calls_total:
                raise DelegationError(
                    f"call budget allocation {calls} exceeds parent "
                    f"remaining {self._calls_total - self._calls_used - self._calls_reserved}")
            if exec_seconds is not None and exec_seconds <= 0:
                raise DelegationError(
                    "exec-seconds allocation must be positive")
            if reserve_exec and exec_seconds is not None \
                    and self._exec_total is not None and \
                    self._exec_used + self._exec_reserved \
                    + exec_seconds > self._exec_total:
                raise DelegationError(
                    "exec-seconds allocation exceeds parent remaining")
            for host, n in host_budgets.items():
                if n <= 0:
                    raise DelegationError(
                        "host budget allocation must be positive")
                total = self._host_total.get(host)
                if reserve_hosts and total is not None:
                    used = self._host_used.get(host, 0) \
                        + self._host_reserved.get(host, 0)
                    if used + n > total:
                        raise DelegationError(
                            f"host budget allocation for {host} "
                            "exceeds parent remaining")
            self._calls_reserved += calls
            if reserve_exec and exec_seconds is not None:
                self._exec_reserved += exec_seconds
            if reserve_hosts:
                for host, n in host_budgets.items():
                    self._host_reserved[host] = \
                        self._host_reserved.get(host, 0) + n
        return BudgetPool(
            calls=calls, exec_seconds=exec_seconds,
            host_budgets=host_budgets, parent=self,
            exec_reserved_in_parent=reserve_exec,
            hosts_reserved_in_parent=frozenset(host_budgets)
            if reserve_hosts else frozenset())

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "calls_total": self._calls_total,
                "calls_used": self._calls_used,
                "calls_reserved": self._calls_reserved,
                "exec_total": self._exec_total,
                "exec_used": round(self._exec_used, 6),
                "exec_reserved": self._exec_reserved,
                "host_total": dict(self._host_total),
                "host_used": dict(self._host_used),
                "host_reserved": dict(self._host_reserved),
            }


# ---------------------------------------------------------------- attenuation

def _paths_narrow(child_paths, parent_paths, what: str) -> None:
    for cp in child_paths:
        if not _under_any(cp, parent_paths):
            raise DelegationError(
                f"delegation widens {what}: {cp} is not under any "
                f"parent {what} path")


def _intersection(a: Path, b: Path) -> Path | None:
    """Deeper of two nested paths, else None (disjoint trees)."""
    if a == b or a in b.parents:
        return b
    if b in a.parents:
        return a
    return None


def _coverage(child_guards, parent_guards, child_reach, what: str) -> None:
    """Every parent guard (secret/protected) area the child can reach
    must stay guarded in the child. Dropping a secret label or a
    protected path while keeping reach into it is widening, even
    though the path lists look 'smaller'."""
    for pg in parent_guards:
        for reach in child_reach:
            inter = _intersection(pg, reach)
            if inter is not None and not _under_any(inter, child_guards):
                raise DelegationError(
                    f"delegation drops {what} coverage: {inter} is "
                    f"reachable by the child but not {what} there")


def check_attenuation(parent: Capabilities, child: Capabilities) -> None:
    """Raise DelegationError unless child <= parent in every dimension."""
    if child.workspace != parent.workspace:
        raise DelegationError("delegation cannot change workspace")
    _paths_narrow(child.read_paths, parent.read_paths, "read")
    _paths_narrow(child.write_paths, parent.write_paths, "write")
    _coverage(child.secret_paths, parent.secret_paths,
              child.read_paths, "secret")
    _coverage(child.protected_paths, parent.protected_paths,
              child.write_paths, "protected")
    if not child.hosts <= parent.hosts:
        raise DelegationError(
            f"delegation widens hosts: "
            f"{sorted(child.hosts - parent.hosts)} not in parent")
    for name, rule in child.commands.items():
        prule = parent.commands.get(name)
        if prule is None:
            raise DelegationError(
                f"delegation widens commands: '{name}' not in parent")
        if rule.max_args > prule.max_args:
            raise DelegationError(
                f"delegation widens max_args for '{name}'")
        if prule.allowed_arg_prefixes:
            if not rule.allowed_arg_prefixes:
                raise DelegationError(
                    f"delegation drops arg constraints for '{name}'")
            for cp in rule.allowed_arg_prefixes:
                if not any(cp == pp or cp.startswith(pp + " ")
                           or cp.startswith(pp + "=")
                           or cp.startswith(pp + "/")
                           for pp in prule.allowed_arg_prefixes):
                    raise DelegationError(
                        f"delegation widens arg prefix {cp!r} "
                        f"for '{name}'")
    for k, v in child.env.items():
        if parent.env.get(k) != v:
            raise DelegationError(
                f"delegation widens env: {k} not granted by parent "
                "with that value")
    if parent.mcp_servers is not None:
        if child.mcp_servers is None or not set(child.mcp_servers) \
                <= set(parent.mcp_servers):
            raise DelegationError("delegation widens mcp_servers")
    if parent.mcp_tools is not None:
        if child.mcp_tools is None:
            raise DelegationError("delegation drops mcp_tools limits")
        for server, tools in child.mcp_tools.items():
            if not tools <= parent.mcp_tools.get(server, frozenset()):
                raise DelegationError(
                    f"delegation widens mcp_tools for '{server}'")
    if parent.mcp_stdio is not None:
        if child.mcp_stdio is None:
            raise DelegationError("delegation drops mcp_stdio limits")
        for server, grant in child.mcp_stdio.items():
            pgrant = parent.mcp_stdio.get(server)
            if pgrant is None:
                # Parent left this server at the minimal default;
                # a child grant for it would widen beyond that.
                if grant["read_paths"] or grant["write_paths"] \
                        or grant["hosts"]:
                    raise DelegationError(
                        f"delegation widens mcp_stdio for '{server}'")
                continue
            _paths_narrow(grant["read_paths"], pgrant["read_paths"],
                          f"mcp_stdio.{server} read")
            _paths_narrow(grant["write_paths"],
                          pgrant["write_paths"],
                          f"mcp_stdio.{server} write")
            if not grant["hosts"] <= pgrant["hosts"]:
                raise DelegationError(
                    f"delegation widens mcp_stdio hosts for "
                    f"'{server}'")
    if not set(child.agent_config) <= set(parent.agent_config):
        raise DelegationError("delegation widens agent_config")
    if child.agent_config and child.agent_home != parent.agent_home:
        raise DelegationError("delegation cannot change agent_home")
    if child.agent_binary is not None \
            and child.agent_binary != parent.agent_binary:
        # The binary bind is a host file made visible in the
        # sandbox; a child naming a different one invents a grant
        # the parent never held. Dropping it is narrowing.
        raise DelegationError("delegation cannot change agent_binary")
    if child.expires_at > parent.expires_at:
        raise DelegationError("delegation extends expiry")
    if child.budget_calls > parent.budget_calls:
        raise DelegationError("delegation exceeds parent call budget")
    if parent.budget_exec_seconds is not None:
        if child.budget_exec_seconds is None \
                or child.budget_exec_seconds > parent.budget_exec_seconds:
            raise DelegationError(
                "delegation exceeds parent exec-seconds budget")
    for host, total in parent.host_budgets.items():
        if host in child.hosts:
            child_total = child.host_budgets.get(host)
            if child_total is None or child_total > total:
                raise DelegationError(
                    f"delegation exceeds parent host budget for {host}")
    _spend_attenuation(parent, child)


def _spend_attenuation(parent: Capabilities,
                       child: Capabilities) -> None:
    """Spending authority only narrows. Dropping spend entirely is
    narrowing; inventing it where the parent had none is widening.
    The approval threshold is an autonomous ceiling, so a *lower*
    child threshold is narrower (more purchases need the owner)."""
    p, c = parent.spend, child.spend
    if c is None:
        return
    if p is None:
        raise DelegationError(
            "delegation invents spending authority the parent "
            "does not hold")
    if c.currency != p.currency:
        raise DelegationError("delegation changes spend currency")
    if c.total_minor > p.total_minor:
        raise DelegationError("delegation exceeds parent spend total")
    if c.per_transaction_minor > p.per_transaction_minor:
        raise DelegationError(
            "delegation exceeds parent per-transaction cap")
    if c.approval_threshold_minor > p.approval_threshold_minor:
        raise DelegationError(
            "delegation raises the autonomous approval threshold")
    if not c.merchants <= p.merchants:
        raise DelegationError(
            f"delegation widens merchants: "
            f"{sorted(c.merchants - p.merchants)} not in parent")
    if not c.categories <= p.categories:
        raise DelegationError(
            f"delegation widens categories: "
            f"{sorted(c.categories - p.categories)} not in parent")
    for name, limit in p.category_limits_minor.items():
        if name in c.categories:
            child_limit = c.category_limits_minor.get(name)
            if child_limit is None or child_limit > limit:
                raise DelegationError(
                    f"delegation exceeds parent category limit "
                    f"for {name}")
    for name, limit in p.merchant_limits_minor.items():
        if name in c.merchants:
            child_limit = c.merchant_limits_minor.get(name)
            if child_limit is None or child_limit > limit:
                raise DelegationError(
                    f"delegation exceeds parent merchant limit "
                    f"for {name}")
    if p.expires_at is not None:
        if c.expires_at is None or c.expires_at > p.expires_at:
            raise DelegationError(
                "delegation extends spend expiry")


# ---------------------------------------------------------------- chain links

def _link_body(*, mandate_id: str, spec: dict, issuer_pk: str,
               subject_pk: str, parent_id: str | None,
               issued_at: float) -> dict:
    return {
        "v": 1,
        "mandate_id": mandate_id,
        "spec": spec,
        "issuer": issuer_pk,
        "subject": subject_pk,
        "parent_id": parent_id,
        "issued_at": issued_at,
    }


def _sign_link(body: dict, issuer: Identity) -> dict:
    link = dict(body)
    link["signature"] = issuer.sign(_canonical(body)).hex()
    return link


def chain_hash(chain: list[dict]) -> str:
    return hashlib.sha256(_canonical(chain)).hexdigest()


def verify_chain(chain: list[dict], trusted_root_pk: str | bytes,
                 *, now: float | None = None) -> list[str]:
    """Third-party chain verification. Returns [] if valid, else the
    list of problems. Needs only public keys -- this is the check a
    provider, auditor, or counterparty runs on a presented chain."""
    problems: list[str] = []
    if not chain or not isinstance(chain, list):
        return ["empty chain"]
    if len(chain) > 32:
        # Each link costs an Ed25519 verify; an unbounded chain
        # is a CPU-amplification vector against verifiers.
        return ["chain too deep (>32 links)"]
    if isinstance(trusted_root_pk, bytes):
        trusted_root_pk = trusted_root_pk.hex()
    now = time.time() if now is None else now
    parent_caps: Capabilities | None = None
    parent_link: dict | None = None
    for i, link in enumerate(chain):
        try:
            body = {k: link[k] for k in
                    ("v", "mandate_id", "spec", "issuer", "subject",
                     "parent_id", "issued_at")}
        except (KeyError, TypeError):
            return problems + [f"link {i}: malformed"]
        if body["v"] != 1 or isinstance(body["v"], bool):
            problems.append(f"link {i}: unknown version {body['v']}")
        issued = body["issued_at"]
        if isinstance(issued, bool) \
                or not isinstance(issued, (int, float)) \
                or issued != issued or issued in (float("inf"),
                                                  float("-inf")):
            return problems + [f"link {i}: issued_at is not finite"]
        try:
            issuer_pk = bytes.fromhex(body["issuer"])
            sig = bytes.fromhex(link.get("signature", ""))
        except (TypeError, ValueError):
            return problems + [f"link {i}: malformed key/signature"]
        if not ed25519.verify(issuer_pk, _canonical(body), sig):
            problems.append(f"link {i}: bad signature")
        if i == 0:
            if body["issuer"] != trusted_root_pk:
                problems.append("root issuer is not the trusted root")
            if body["parent_id"] is not None:
                problems.append("root link must have parent_id null")
        else:
            if body["parent_id"] != parent_link["mandate_id"]:
                problems.append(f"link {i}: parent_id mismatch")
            if body["issuer"] != parent_link["subject"]:
                problems.append(
                    f"link {i}: issuer is not the parent subject "
                    "(only the holder may delegate further)")
        try:
            caps = compile_mandate(body["spec"], now=body["issued_at"],
                                   require_workspace=False)
        except Exception as e:
            problems.append(f"link {i}: spec does not compile: {e}")
            return problems
        if parent_caps is not None:
            try:
                check_attenuation(parent_caps, caps)
            except DelegationError as e:
                problems.append(f"link {i}: {e}")
        parent_caps = caps
        parent_link = link
    if parent_caps is not None and now > parent_caps.expires_at:
        problems.append("leaf mandate expired")
    return problems


# ---------------------------------------------------------------- revocation

class RevocationRegistry:
    """Signed revocation records, checked on every call.

    In-memory by default; pass ``path`` for an append-only JSONL file
    shared across processes (a parent process revokes, a child
    session in another process sees it on its next call -- the file
    is stat'ed per check and re-read only when it changed).
    A record is honored only if signed by the issuer of the revoked
    link or by an ancestor's issuer/subject; the session validates
    that against its chain, so forged records are inert.
    """

    def __init__(self, path: str | Path | None = None):
        self._path = Path(path) if path else None
        self._records: list[dict] = []
        self._lock = threading.Lock()
        self._file_stamp: tuple | None = None
        # Verified-signature cache: revocation is checked on every
        # tool call, and Ed25519 verify is ~6ms pure-Python. Without
        # this, a registry with records would tax every call (and
        # forged records would be a slowdown vector).
        self._verify_cache: dict[tuple, bool] = {}
        if self._path is not None:
            self._reload_file()

    def revoke(self, mandate_id: str, *, by: Identity,
               reason: str = "revoked by issuer") -> dict:
        body = {"v": 1, "mandate_id": mandate_id,
                "revoked_by": by.public_key_hex,
                "revoked_at": round(time.time(), 3), "reason": reason}
        record = dict(body)
        record["signature"] = by.sign(_canonical(body)).hex()
        with self._lock:
            self._records.append(record)
            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._path.open("a") as f:
                    f.write(json.dumps(record) + "\n")
                self._stamp_file()
        return record

    def _stamp_file(self):
        try:
            st = self._path.stat()
            self._file_stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            self._file_stamp = None

    def _reload_file(self):
        try:
            st = self._path.stat()
        except OSError:
            return
        stamp = (st.st_mtime_ns, st.st_size)
        if stamp == self._file_stamp:
            return
        self._file_stamp = stamp
        try:
            lines = self._path.read_text().splitlines()
        except OSError:
            return
        records = []
        for line in lines:
            try:
                records.append(json.loads(line))
            except ValueError:
                continue  # torn last line: ignore, next check re-reads
        with self._lock:
            # File is authoritative for file-backed registries;
            # in-memory records from this process are in the file too.
            self._records = records

    def records(self) -> list[dict]:
        if self._path is not None:
            self._reload_file()
        with self._lock:
            return list(self._records)

    def revocation_for(self, chain: list[dict]) -> dict | None:
        """The first valid revocation hitting any link of chain."""
        # Who may revoke link i: its issuer, or any ancestor's
        # issuer/subject (a grandparent can kill the whole subtree).
        authorized: dict[str, set[str]] = {}
        ancestors: set[str] = set()
        for link in chain:
            authorized[link["mandate_id"]] = \
                ancestors | {link["issuer"]}
            ancestors |= {link["issuer"], link["subject"]}
        for record in self.records():
            allowed = authorized.get(record.get("mandate_id"))
            if not allowed or record.get("revoked_by") not in allowed:
                continue
            body = {k: record.get(k) for k in
                    ("v", "mandate_id", "revoked_by", "revoked_at",
                     "reason")}
            cache_key = (record.get("mandate_id"),
                         record.get("revoked_by"),
                         record.get("signature"))
            ok = self._verify_cache.get(cache_key)
            if ok is None:
                try:
                    ok = ed25519.verify(
                        bytes.fromhex(record["revoked_by"]),
                        _canonical(body),
                        bytes.fromhex(record.get("signature", "")))
                except Exception:
                    ok = False
                self._verify_cache[cache_key] = ok
            if ok:
                return record
        return None


# ---------------------------------------------------------------- mandate node

class DelegatedMandate:
    """One node in a delegation chain: signed spec + budget pool.

    ``session()`` runs tool calls under this mandate with revocation
    checked per call; ``delegate()`` mints a narrower child.
    """

    def __init__(self, chain: list[dict], pool: BudgetPool,
                 registry: RevocationRegistry | None = None):
        self.chain = chain
        self.pool = pool
        self.registry = registry or RevocationRegistry()
        self.spec = chain[-1]["spec"]
        self.mandate_id = chain[-1]["mandate_id"]
        self.subject_pk = chain[-1]["subject"]
        self.issuer_pk = chain[-1]["issuer"]

    @property
    def depth(self) -> int:
        return len(self.chain)

    @property
    def chain_hash(self) -> str:
        return chain_hash(self.chain)

    def compile(self) -> Capabilities:
        return compile_mandate(self.spec)

    def _gate_reason(self) -> str | None:
        record = self.registry.revocation_for(self.chain)
        if record is not None:
            return (f"mandate {record['mandate_id'][:8]} revoked: "
                    f"{record.get('reason', 'revoked')}")
        return None

    def revoked(self) -> bool:
        return self._gate_reason() is not None

    def delegate(self, child_spec: dict, *, issuer: Identity,
                 subject: Identity,
                 budget_calls: int | None = None,
                 budget_exec_seconds: float | None = None,
                 host_budgets: dict | None = None) -> "DelegatedMandate":
        """Mint a narrower child mandate.

        ``issuer`` must be this mandate's subject (only the holder
        delegates). Budget arguments allocate from this mandate's
        pool; omitted values fall back to the child spec's, then to
        this mandate's remaining budget. The signed child spec always
        carries the allocated budgets, so the chain alone proves the
        split never exceeded the parent.
        """
        if issuer.public_key_hex != self.subject_pk:
            raise DelegationError(
                "only the mandate holder (subject) may delegate")
        if self.revoked():
            raise DelegationError("cannot delegate a revoked mandate")
        spec = dict(child_spec)
        parent_caps = self.compile()
        # Normalize expiry to absolute so the chain is self-contained.
        # An explicit expires_at beyond the parent is a widening
        # attempt and is refused; a ttl-derived expiry is clamped
        # (copying the parent spec's ttl would otherwise always
        # overshoot by the elapsed milliseconds).
        now = time.time()
        if "expires_at" not in spec:
            spec["expires_at"] = min(
                now + float(spec.pop("ttl_seconds", 3600)),
                parent_caps.expires_at)
        else:
            spec.pop("ttl_seconds", None)
            if float(spec["expires_at"]) > parent_caps.expires_at:
                raise DelegationError("delegation extends expiry")
        # Budgets: allocation wins, then spec, then parent remaining.
        calls = budget_calls if budget_calls is not None \
            else int(spec.get("budget_calls", self.pool.calls_left()))
        exec_seconds = budget_exec_seconds \
            if budget_exec_seconds is not None \
            else spec.get("budget_exec_seconds",
                          parent_caps.budget_exec_seconds)
        hosts_alloc = host_budgets if host_budgets is not None \
            else spec.get("host_budgets")
        if hosts_alloc is None and parent_caps.host_budgets:
            # Inherit caps for hosts the child keeps, so attenuation
            # (child must carry a cap <= parent) holds by construction.
            child_hosts = {h.lower() for h in spec.get("hosts", [])}
            hosts_alloc = {h: n for h, n in
                           parent_caps.host_budgets.items()
                           if h in child_hosts} or None
        # Spend narrowing convenience: copying the parent spend and
        # lowering only the total would otherwise fail compilation
        # (per-transaction cap above the new total). Clamp the
        # derived caps down -- narrowing only, and the signed spec
        # carries the clamped values explicitly.
        if isinstance(spec.get("spend"), dict):
            spend = dict(spec["spend"])
            total = spend.get("total_minor")
            if isinstance(total, int) and not isinstance(total, bool):
                per_tx = spend.get("per_transaction_minor", total)
                if isinstance(per_tx, int) \
                        and not isinstance(per_tx, bool):
                    spend["per_transaction_minor"] = min(per_tx, total)
                    threshold = spend.get(
                        "approval_threshold_minor",
                        spend["per_transaction_minor"])
                    if isinstance(threshold, int) \
                            and not isinstance(threshold, bool):
                        spend["approval_threshold_minor"] = min(
                            threshold,
                            spend["per_transaction_minor"])
            spec["spend"] = spend
        spec["budget_calls"] = calls
        if exec_seconds is not None:
            spec["budget_exec_seconds"] = float(exec_seconds)
        else:
            spec.pop("budget_exec_seconds", None)
        if hosts_alloc:
            spec["host_budgets"] = {h.lower(): int(n)
                                    for h, n in hosts_alloc.items()}
        else:
            spec.pop("host_budgets", None)
        child_caps = compile_mandate(spec, now=now)
        check_attenuation(parent_caps, child_caps)
        child_pool = self.pool.allocate(
            calls=calls, exec_seconds=exec_seconds,
            host_budgets=hosts_alloc,
            reserve_exec=budget_exec_seconds is not None,
            reserve_hosts=host_budgets is not None)
        mandate_id = hashlib.sha256(
            _canonical({"parent": self.mandate_id, "spec": spec,
                        "subject": subject.public_key_hex,
                        "nonce": os.urandom(8).hex()})).hexdigest()
        link = _sign_link(_link_body(
            mandate_id=mandate_id, spec=spec,
            issuer_pk=issuer.public_key_hex,
            subject_pk=subject.public_key_hex,
            parent_id=self.mandate_id, issued_at=round(now, 3)), issuer)
        return DelegatedMandate(self.chain + [link], child_pool,
                                registry=self.registry)

    def revoke(self, *, by: Identity,
               reason: str = "revoked by issuer") -> dict:
        """Revoke this mandate (and thus its whole subtree)."""
        return self.registry.revoke(self.mandate_id, by=by,
                                    reason=reason)

    def session(self, **kwargs):
        from .sdk import Session
        return Session(delegated=self, **kwargs)

    def __repr__(self):
        return (f"DelegatedMandate({self.mandate_id[:8]} "
                f"depth={self.depth})")


def issue_root(spec: dict, *, issuer: Identity, subject: Identity,
               registry: RevocationRegistry | None = None
               ) -> DelegatedMandate:
    """Sign a root mandate. ``issuer`` is the trust anchor a verifier
    pins; ``subject`` is the agent that may use/delegate it."""
    spec = dict(spec)
    now = time.time()
    if "expires_at" not in spec:
        spec["expires_at"] = now + float(spec.pop("ttl_seconds", 3600))
    else:
        spec.pop("ttl_seconds", None)
    caps = compile_mandate(spec, now=now)
    mandate_id = hashlib.sha256(
        _canonical({"spec": spec, "issuer": issuer.public_key_hex,
                    "subject": subject.public_key_hex,
                    "nonce": os.urandom(8).hex()})).hexdigest()
    link = _sign_link(_link_body(
        mandate_id=mandate_id, spec=spec,
        issuer_pk=issuer.public_key_hex,
        subject_pk=subject.public_key_hex,
        parent_id=None, issued_at=round(now, 3)), issuer)
    pool = BudgetPool(calls=caps.budget_calls,
                      exec_seconds=caps.budget_exec_seconds,
                      host_budgets=caps.host_budgets)
    return DelegatedMandate([link], pool, registry=registry)
