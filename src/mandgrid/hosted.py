"""Hosted Mandgrid prototype: the billing bridge, locally runnable.

Design: ~/workspace/mandgrid-infra/hosted/HOSTED.md

This is a *prototype* of the hosted control plane, not a public
service. It implements the exact shape the real one will have --
same mandate dict, same receipt format, same session semantics as
local execution -- with three deliberate substitutions:

- execution backend: the local isolation runner (bubblewrap /
  Landlock / seatbelt / plain) instead of a per-tenant microVM;
- auth: static bearer tokens mapped to tenants instead of
  GitHub OAuth + scoped API keys;
- billing: a mock ledger. The meter, free credit, and budget cap
  are real; no payment is ever taken (``payment_mode: "mock"``).

The point being proven is the UX contract from UX-DESIGN.md:
local -> hosted is one flag, the mandate and receipts do not
change shape, the free tier is a small version of production
(same API, same isolation, same receipts -- only quantity
limits differ), and the budget cap stops execution instead of
producing a surprise bill.

Workspace sync excludes secret paths client-side: secrets are
never uploaded. The mandate still names them, so the hosted
session enforces the same capability set; the files simply do
not exist server-side, which is the strongest form of the
"secrets are invisible" guarantee.

Stdlib only, like the rest of the product.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import secrets as _secrets
import shutil
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Pricing hypothesis (PLATFORM.md / UX-DESIGN.md): one line.
RATE_PER_AGENT_HOUR_USD = 0.35
FREE_CREDIT_USD = 30.0          # per month, every account
DEFAULT_BUDGET_CAP_USD = 50.0   # monthly due cap, on by default

# Quantity limits: the free tier differs from paid in *amount*,
# never in semantics. These caps apply to every tenant in the
# prototype; production raises them with payment method on file.
MAX_SESSIONS_PER_TENANT = 4
MAX_SYNC_FILES = 2000
MAX_SYNC_BYTES = 16 * 1024 * 1024
MAX_SYNC_FILE_BYTES = 4 * 1024 * 1024
EXCLUDED_DIRS = {".mandgrid", ".git", "__pycache__", "node_modules"}


class HostedError(Exception):
    """Client-side view of a hosted API error."""

    def __init__(self, status: int, code: str, message: str,
                 payload: dict | None = None):
        super().__init__(f"hosted {status} {code}: {message}")
        self.status = status
        self.code = code
        self.message = message
        self.payload = payload or {}


# ---------------------------------------------------------------- billing

@dataclass
class BillingAccount:
    """Monthly meter: free credit first, then mock due, hard cap.

    The cap is on *due* (amount beyond free credit), matching the
    UX promise: "$30 free every month, budget cap $50/mo" means
    the worst case bill is $50, never $80.
    """

    tenant_id: str
    free_credit_usd: float = FREE_CREDIT_USD
    budget_cap_usd: float = DEFAULT_BUDGET_CAP_USD
    rate_per_agent_hour: float = RATE_PER_AGENT_HOUR_USD
    _period: str = ""
    _exec_seconds: float = 0.0
    _sessions: int = 0
    # Control-plane facts (PRICING-EXPERIMENT funnel): timestamps are
    # billing facts, recorded server-side, never telemetry.
    signed_up_at: float | None = None
    card_registered_at: float | None = None
    card_active: bool = False
    card_required: bool = False
    churned_at: float | None = None
    first_charge_at: float | None = None
    paid_usd: float = 0.0
    identity_provider: str | None = None
    identity_subject: str | None = None
    _paid_period_usd: float = 0.0
    events: list = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self):
        for name in ("free_credit_usd", "budget_cap_usd",
                     "rate_per_agent_hour"):
            value = getattr(self, name)
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value) or value < 0:
                raise ValueError(f"{name} must be finite and >= 0")

    def _roll_period(self, now: float) -> None:
        period = time.strftime("%Y-%m", time.gmtime(now))
        if period != self._period:
            self._period = period
            self._exec_seconds = 0.0
            self._sessions = 0
            self._paid_period_usd = 0.0

    def _snapshot_locked(self) -> dict:
        agent_hours = self._exec_seconds / 3600.0
        gross = agent_hours * self.rate_per_agent_hour
        credit_used = min(gross, self.free_credit_usd)
        due = max(0.0, gross - credit_used - self._paid_period_usd)
        return {
            "tenant_id": self.tenant_id,
            "period": self._period,
            "sessions": self._sessions,
            "exec_seconds": round(self._exec_seconds, 6),
            "agent_hours": round(agent_hours, 6),
            "rate_per_agent_hour_usd": self.rate_per_agent_hour,
            "gross_usd": round(gross, 6),
            "free_credit_total_usd": self.free_credit_usd,
            "free_credit_used_usd": round(credit_used, 6),
            "free_credit_remaining_usd": round(
                self.free_credit_usd - credit_used, 6),
            "due_usd": round(due, 6),
            "budget_cap_usd": self.budget_cap_usd,
            "budget_remaining_usd": round(
                max(0.0, self.budget_cap_usd - due), 6),
            "signed_up_at": self.signed_up_at,
            "card_registered": self.card_active,
            "card_registered_at": self.card_registered_at,
            "card_required": self.card_required,
            "churned": self.churned_at is not None and not self.card_active,
            "churned_at": self.churned_at,
            "first_charge_at": self.first_charge_at,
            "paid_usd": round(self.paid_usd, 6),
            "payment_mode": "mock",
            "payment_note": "prototype ledger; no payment is taken",
        }

    def snapshot(self, *, now: float | None = None) -> dict:
        with self._lock:
            self._roll_period(time.time() if now is None else now)
            return self._snapshot_locked()

    def budget_exhausted(self, *, now: float | None = None) -> bool:
        snap = self.snapshot(now=now)
        return snap["due_usd"] >= snap["budget_cap_usd"]

    def charge(self, exec_seconds: float, *,
               now: float | None = None) -> dict:
        """Meter executed seconds. Returns the post-charge snapshot.

        A single exec may overshoot the cap by its own duration
        (bounded by the executor timeout); the *next* exec is
        refused. Production caps mandate budget_exec_seconds by
        the remaining budget instead -- see HOSTED.md.
        """
        if not math.isfinite(exec_seconds):
            raise ValueError("exec_seconds must be finite")
        with self._lock:
            self._roll_period(time.time() if now is None else now)
            self._exec_seconds += max(0.0, exec_seconds)
            return self._snapshot_locked()

    def note_session(self, *, now: float | None = None) -> None:
        with self._lock:
            self._roll_period(time.time() if now is None else now)
            self._sessions += 1

    def _event(self, kind: str, now: float) -> None:
        self.events.append({"kind": kind, "at": now})

    def register_card(self, *, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        with self._lock:
            if not self.card_active:
                self.card_registered_at = now
                self._event("card_registered", now)
            self.card_active = True
            self.churned_at = None
            self._roll_period(now)
            return self._snapshot_locked()

    def churn(self, *, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        with self._lock:
            self.card_active = False
            self.churned_at = now
            self._event("churned", now)
            self._roll_period(now)
            return self._snapshot_locked()

    def collect_mock(self, *, now: float | None = None) -> dict:
        """Simulate the payment provider settling outstanding due.

        Production replaces this with a signed provider webhook;
        the ledger transition (due -> paid, first_charge_at) is
        the same. No real payment exists in the prototype.
        """
        now = time.time() if now is None else now
        with self._lock:
            self._roll_period(now)
            snap = self._snapshot_locked()
            due = snap["due_usd"]
            if due <= 0:
                raise ValueError("nothing due to collect")
            if not self.card_active:
                raise ValueError("no card on file to charge")
            self._paid_period_usd += due
            self.paid_usd += due
            if self.first_charge_at is None:
                self.first_charge_at = now
                self._event("first_charge", now)
            return self._snapshot_locked()

    def funnel_record(self) -> dict:
        with self._lock:
            return {"signed_up": self.signed_up_at is not None,
                    "card_registered": self.card_active,
                    "paid_usd": self.paid_usd,
                    "churned": self.churned_at is not None
                    and not self.card_active}

    def to_dict(self) -> dict:
        with self._lock:
            return {k: getattr(self, k) for k in (
                "tenant_id", "free_credit_usd", "budget_cap_usd",
                "rate_per_agent_hour", "_period", "_exec_seconds",
                "_sessions", "signed_up_at", "card_registered_at",
                "card_active", "card_required", "churned_at",
                "first_charge_at", "paid_usd", "identity_provider",
                "identity_subject", "_paid_period_usd", "events")}

    @classmethod
    def from_dict(cls, d: dict) -> "BillingAccount":
        acct = cls(tenant_id=d["tenant_id"],
                   free_credit_usd=d.get("free_credit_usd", FREE_CREDIT_USD),
                   budget_cap_usd=d.get("budget_cap_usd", DEFAULT_BUDGET_CAP_USD),
                   rate_per_agent_hour=d.get("rate_per_agent_hour", RATE_PER_AGENT_HOUR_USD))
        for k in ("_period", "_exec_seconds", "_sessions", "signed_up_at",
                  "card_registered_at", "card_active", "card_required",
                  "churned_at", "first_charge_at", "paid_usd",
                  "identity_provider", "identity_subject",
                  "_paid_period_usd", "events"):
            if k in d:
                setattr(acct, k, d[k])
        return acct

    def set_budget_cap(self, cap_usd: float) -> dict:
        # NaN cap compares False against every due amount, i.e.
        # unlimited spend (red-team round 2; Python json accepts
        # NaN/Infinity literals by default).
        if isinstance(cap_usd, bool) \
                or not isinstance(cap_usd, (int, float)) \
                or not math.isfinite(cap_usd) or cap_usd < 0:
            raise ValueError(
                "budget cap must be a finite number >= 0")
        with self._lock:
            self.budget_cap_usd = float(cap_usd)
            self._roll_period(time.time())
            return self._snapshot_locked()


# ---------------------------------------------------------------- sync

def collect_workspace_files(spec: dict) -> dict:
    """Files to upload for a hosted session: {relpath: base64}.

    Secret paths are excluded -- they never leave the machine.
    The mandate still declares them, so hosted enforcement is
    identical; the files simply do not exist server-side.
    Symlinks are not followed (a symlink could point at a secret).
    """
    workspace = Path(spec["workspace"]).expanduser().resolve()
    secret_roots = []
    for rel in spec.get("secret_paths", []):
        p = Path(rel).expanduser()
        secret_roots.append(
            (p if p.is_absolute() else workspace / p).resolve())

    # A hardlink alias of a secret file outside the secret tree
    # resolves to a non-secret path but carries secret bytes;
    # exclude by inode as well as by path (red-team round 2).
    secret_inodes = set()
    for r in secret_roots:
        try:
            if r.is_dir():
                for p in r.rglob("*"):
                    if p.is_file() and not p.is_symlink():
                        st = p.stat()
                        secret_inodes.add((st.st_dev, st.st_ino))
            elif r.is_file():
                st = r.stat()
                secret_inodes.add((st.st_dev, st.st_ino))
        except OSError:
            continue

    def is_secret(path: Path) -> bool:
        if any(path == r or r in path.parents for r in secret_roots):
            return True
        try:
            st = path.stat()
        except OSError:
            return False
        return (st.st_dev, st.st_ino) in secret_inodes

    files: dict[str, str] = {}
    total = 0
    for root, dirs, names in os.walk(workspace):
        root_p = Path(root)
        dirs[:] = [d for d in dirs
                   if d not in EXCLUDED_DIRS
                   and not (root_p / d).is_symlink()
                   and not is_secret((root_p / d).resolve())]
        for name in names:
            path = root_p / name
            if path.is_symlink() or is_secret(path.resolve()):
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if len(data) > MAX_SYNC_FILE_BYTES:
                continue
            total += len(data)
            if total > MAX_SYNC_BYTES or len(files) >= MAX_SYNC_FILES:
                raise HostedError(
                    413, "workspace_too_large",
                    "workspace sync exceeds prototype limits "
                    f"({MAX_SYNC_FILES} files / "
                    f"{MAX_SYNC_BYTES // (1024 * 1024)}MiB); "
                    "production sync is incremental (HOSTED.md)")
            rel = path.relative_to(workspace).as_posix()
            files[rel] = base64.b64encode(data).decode()
    return files


def _materialize(files: dict, workspace: Path) -> None:
    """Write uploaded files under the tenant workspace.

    Rejects absolute paths and ``..`` escapes: the sync payload is
    untrusted input even from an authenticated tenant, because a
    compromised client must not write outside its tenant dir.
    """
    if not isinstance(files, dict):
        raise ValueError("'files' must be an object of relpath -> base64")
    if len(files) > MAX_SYNC_FILES:
        raise ValueError("too many files in sync payload")
    total = 0
    for rel, encoded in files.items():
        if not isinstance(rel, str) or not isinstance(encoded, str):
            raise ValueError("sync payload must map strings to strings")
        parts = Path(rel).parts
        if Path(rel).is_absolute() or ".." in parts or not parts:
            raise ValueError(f"unsafe sync path: {rel!r}")
        if any(p in EXCLUDED_DIRS for p in parts):
            continue
        data = base64.b64decode(encoded, validate=True)
        if len(data) > MAX_SYNC_FILE_BYTES:
            raise ValueError(f"sync file too large: {rel!r}")
        total += len(data)
        if total > MAX_SYNC_BYTES:
            raise ValueError("sync payload too large")
        dest = workspace.joinpath(*parts)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)


# ---------------------------------------------------------------- server

@dataclass
class _HostedSession:
    session_id: str
    tenant_id: str
    region: str
    mandate_spec: dict          # as submitted, workspace rewritten
    workspace: Path
    session: object             # mandgrid.sdk.Session
    lock: threading.Lock = field(default_factory=threading.Lock)
    billed_exec_seconds: float = 0.0
    closed: bool = False
    final_receipts: list | None = None
    final_head: dict | None = None


class HostedServer:
    """Local prototype of the hosted control plane.

    tenants: {bearer_token: {"tenant_id": str,
                              "free_credit_usd": float (optional),
                              "budget_cap_usd": float (optional)}}
    """

    def __init__(self, *, tenants: dict | None = None,
                 region: str = "local-1", isolation: str | None = None,
                 root: str | None = None,
                 state_path: str | None = None):
        self.region = region
        self.isolation = isolation
        self.root = Path(root or tempfile.mkdtemp(
            prefix="mandgrid-hosted-"))
        self.state_path = Path(state_path) if state_path else None
        self._accounts: dict[str, BillingAccount] = {}
        self._keys: dict[str, dict] = {}   # sha256(key) -> record
        self._legacy_tokens: dict[str, str] = {}
        self._load_state()
        for token, cfg in (tenants or {}).items():
            tid = cfg["tenant_id"]
            if tid not in self._accounts:
                self._accounts[tid] = BillingAccount(
                    tenant_id=tid,
                    free_credit_usd=cfg.get("free_credit_usd",
                                            FREE_CREDIT_USD),
                    budget_cap_usd=cfg.get("budget_cap_usd",
                                           DEFAULT_BUDGET_CAP_USD))
            self._legacy_tokens[token] = tid
        self._sessions: dict[str, _HostedSession] = {}
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- persistence ---------------------------------------------------
    # Tenant/billing/funnel/key state survives restart; sessions do
    # not (workspaces are deleted at close by design). Production
    # swaps this JSON file for a database; the record shapes are
    # the contract. API keys are stored only as SHA-256 hashes.

    def _load_state(self) -> None:
        if not self.state_path or not self.state_path.exists():
            return
        data = json.loads(self.state_path.read_text())
        for d in data.get("accounts", []):
            acct = BillingAccount.from_dict(d)
            self._accounts[acct.tenant_id] = acct
        self._keys = data.get("keys", {})

    def _save_state(self) -> None:
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"schema": "mandgrid-hosted-state/1",
                   "accounts": [a.to_dict()
                                for a in self._accounts.values()],
                   "keys": self._keys}
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(self.state_path)

    # -- identity / API keys -------------------------------------------
    # Production: GitHub OAuth (authorization code + PKCE) proves
    # identity, then this same signup mints the tenant and first
    # API key. The prototype's "local" provider is an unverified
    # substitute for exercising the flow offline; it must never be
    # exposed publicly (see hosted/DEPLOY.md).

    def _mint_key(self, tenant_id: str, scopes: list) -> tuple[str, str]:
        key = "mg_" + _secrets.token_urlsafe(32)
        key_id = "key_" + _secrets.token_hex(6)
        self._keys[hashlib.sha256(key.encode()).hexdigest()] = {
            "key_id": key_id, "tenant_id": tenant_id,
            "scopes": sorted(scopes), "created_at": time.time(),
            "revoked_at": None, "last_used_at": None}
        return key, key_id

    def signup(self, payload: dict) -> dict:
        provider = payload.get("identity_provider")
        subject = payload.get("identity_subject")
        if provider not in ("github", "local"):
            raise _ApiError(400, "invalid_identity",
                            "identity_provider must be 'github' "
                            "(production OAuth) or 'local' (prototype)")
        if not isinstance(subject, str) or not subject.strip() \
                or len(subject) > 128:
            raise _ApiError(400, "invalid_identity",
                            "identity_subject is required")
        if payload.get("accept_price") is not True:
            raise _ApiError(
                400, "price_not_accepted",
                f"hosted is ${RATE_PER_AGENT_HOUR_USD}/agent-hour, "
                f"first ${FREE_CREDIT_USD:.0f}/month free, budget "
                f"cap ${DEFAULT_BUDGET_CAP_USD:.0f}/month by "
                "default; accept_price=true records that the price "
                "was shown before signup")
        if payload.get("accept_terms") is not True:
            raise _ApiError(400, "terms_not_accepted",
                            "accept_terms=true is required")
        with self._lock:
            for a in self._accounts.values():
                if a.identity_provider == provider \
                        and a.identity_subject == subject:
                    raise _ApiError(409, "already_signed_up",
                                    "this identity already has a "
                                    "hosted account; log in instead")
            tenant_id = "ten_" + _secrets.token_hex(8)
            acct = BillingAccount(
                tenant_id=tenant_id, signed_up_at=time.time(),
                card_required=True, identity_provider=provider,
                identity_subject=subject)
            acct._event("signed_up", acct.signed_up_at)
            self._accounts[tenant_id] = acct
            key, key_id = self._mint_key(tenant_id, ["admin"])
            self._save_state()
        return {"tenant_id": tenant_id, "api_key": key,
                "key_id": key_id, "scopes": ["admin"],
                "identity_provider": provider,
                "identity_verified": False,
                "identity_note": "prototype: identity is asserted, "
                "not OAuth-verified; production verifies via "
                "GitHub OAuth before minting (hosted/DEPLOY.md)",
                "card_required": True,
                "next_step": "register a card (POST /v1/card); "
                "nothing is charged until the free credit is "
                "exhausted",
                "billing": acct.snapshot()}

    def register_card(self, account: BillingAccount,
                      payload: dict) -> dict:
        ref = payload.get("payment_method_ref")
        if not isinstance(ref, str) or not (
                ref.startswith("pm_") or ref.startswith("mock_")):
            raise _ApiError(
                400, "invalid_payment_method",
                "payment_method_ref must be a provider token "
                "(pm_...); card numbers never touch this API")
        snap = account.register_card()
        self._save_state()
        return {"billing": snap, "payment_mode": "mock"}

    def churn(self, account: BillingAccount) -> dict:
        snap = account.churn()
        self._save_state()
        return {"billing": snap}

    def collect_mock(self, account: BillingAccount) -> dict:
        try:
            snap = account.collect_mock()
        except ValueError as e:
            raise _ApiError(409, "nothing_to_collect", str(e))
        self._save_state()
        return {"billing": snap, "payment_mode": "mock",
                "note": "simulated provider settlement; production "
                "is a signed payment-provider webhook"}

    def create_api_key(self, account: BillingAccount,
                       payload: dict) -> dict:
        scopes = payload.get("scopes") or ["execute"]
        if not isinstance(scopes, list) or not scopes or not set(
                scopes) <= {"execute", "usage", "admin"}:
            raise _ApiError(400, "invalid_scopes",
                            "scopes must be a non-empty subset of "
                            "execute/usage/admin")
        with self._lock:
            key, key_id = self._mint_key(account.tenant_id, scopes)
            self._save_state()
        return {"api_key": key, "key_id": key_id,
                "scopes": sorted(scopes),
                "note": "shown once; only its hash is stored"}

    def revoke_api_key(self, account: BillingAccount,
                       key_id: str) -> dict:
        with self._lock:
            for rec in self._keys.values():
                if rec["key_id"] == key_id \
                        and rec["tenant_id"] == account.tenant_id:
                    rec["revoked_at"] = time.time()
                    self._save_state()
                    return {"key_id": key_id, "revoked": True}
        raise _ApiError(404, "not_found", "no such key")

    def funnel_counts(self) -> dict:
        from .telemetry import hosted_funnel_counts
        return hosted_funnel_counts(
            [a.funnel_record() for a in self._accounts.values()])

    # -- lifecycle ---------------------------------------------------

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    def start(self, host: str = "127.0.0.1", port: int = 0) -> "HostedServer":
        handler = _make_handler(self)
        self._httpd = ThreadingHTTPServer((host, port), handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        for hs in sessions:
            self._close_session(hs)
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        shutil.rmtree(self.root, ignore_errors=True)

    # -- domain operations (transport-independent) --------------------

    def _account(self, token: str | None) -> BillingAccount | None:
        auth = self._authorize(token)
        return auth[0] if auth else None

    def _authorize(self, token: str | None):
        """Return (account, scopes) or None. Constant-shape lookup:
        legacy dev tokens and hashed API keys take the same path
        out; revoked keys are indistinguishable from unknown."""
        if not token:
            return None
        digest = hashlib.sha256(token.encode()).hexdigest()
        rec = self._keys.get(digest)
        if rec is not None:
            if rec.get("revoked_at"):
                return None
            acct = self._accounts.get(rec["tenant_id"])
            if acct is None:
                return None
            rec["last_used_at"] = time.time()
            return acct, set(rec["scopes"])
        tid = self._legacy_tokens.get(token)
        if tid is not None:
            return self._accounts[tid], {"admin"}
        return None

    def create_session(self, account: BillingAccount, payload: dict) -> dict:
        from .kernel import MandateError
        from .sdk import Mandate

        spec = payload.get("mandate")
        if not isinstance(spec, dict) or "workspace" not in spec:
            raise _ApiError(400, "invalid_mandate",
                            "'mandate' object with 'workspace' required")
        region = payload.get("region") or self.region
        if region != self.region:
            raise _ApiError(
                409, "region_unavailable",
                f"region {region!r} not served here; "
                f"available: [{self.region}]")
        if account.churned_at is not None and not account.card_active:
            raise _ApiError(403, "account_churned",
                            "account is cancelled; register a card "
                            "to resume", {"billing": account.snapshot()})
        if account.card_required and not account.card_active:
            raise _ApiError(
                402, "card_required",
                "hosted signup requires a card on file; nothing "
                "is charged until the free credit is exhausted. "
                "POST /v1/card with a provider payment token",
                {"billing": account.snapshot()})
        if account.budget_exhausted():
            raise _ApiError(402, "budget_exceeded",
                            "monthly budget cap reached; raise it "
                            "with POST /v1/budget or wait for the "
                            "next period",
                            {"billing": account.snapshot()})
        with self._lock:
            open_count = sum(
                1 for s in self._sessions.values()
                if s.tenant_id == account.tenant_id and not s.closed)
            if open_count >= MAX_SESSIONS_PER_TENANT:
                raise _ApiError(
                    429, "too_many_sessions",
                    f"max {MAX_SESSIONS_PER_TENANT} concurrent "
                    "sessions per tenant in the prototype")

        session_id = "ses_" + _secrets.token_hex(8)
        if not account.tenant_id or "/" in account.tenant_id \
                or account.tenant_id in (".", ".."):
            raise _ApiError(400, "invalid_tenant",
                            "tenant_id is not a safe path component")
        workspace = (self.root / account.tenant_id / session_id
                     / "workspace")
        workspace.mkdir(parents=True)
        try:
            _materialize(payload.get("files") or {}, workspace)
        except ValueError as e:
            shutil.rmtree(workspace.parent, ignore_errors=True)
            raise _ApiError(400, "invalid_sync", str(e))

        # The mandate is stored and enforced exactly as submitted;
        # only the workspace location is rewritten to the tenant
        # dir, and agent_home points at an empty tenant home
        # (local agent config/auth is never uploaded).
        # Tenant-supplied path grants must stay inside the tenant
        # workspace. Locally an absolute read_path is the owner's
        # own choice; hosted, it is a cross-tenant read/write of
        # another tenant's workspace or the host filesystem
        # (red-team round 2 breakthrough).
        def _inside(raw) -> bool:
            if not isinstance(raw, str) or not raw:
                return False
            p = Path(raw).expanduser()
            resolved = (p if p.is_absolute()
                        else workspace / p).resolve()
            return resolved == workspace.resolve() \
                or workspace.resolve() in resolved.parents

        for key in ("read_paths", "write_paths", "secret_paths",
                    "protected_paths"):
            for raw in spec.get(key) or []:
                if not _inside(raw):
                    shutil.rmtree(workspace.parent,
                                  ignore_errors=True)
                    raise _ApiError(
                        400, "invalid_mandate",
                        f"'{key}' grant {raw!r} escapes the "
                        "tenant workspace")
        for server, grant in (spec.get("mcp_stdio")
                              or {}).items():
            if isinstance(grant, dict):
                for key in ("read_paths", "write_paths"):
                    for raw in grant.get(key) or []:
                        if not _inside(raw):
                            shutil.rmtree(workspace.parent,
                                          ignore_errors=True)
                            raise _ApiError(
                                400, "invalid_mandate",
                                f"'mcp_stdio.{server}.{key}' grant "
                                f"{raw!r} escapes the tenant "
                                "workspace")
        if spec.get("agent_home") is not None:
            # agent_home is rewritten below only when agent_config
            # is present; a bare agent_home would point the session
            # at a host directory.
            spec = {k: v for k, v in spec.items()
                    if k != "agent_home"}
        server_spec = dict(spec)
        server_spec["workspace"] = str(workspace)
        if server_spec.get("agent_config"):
            home = workspace.parent / "home"
            home.mkdir(exist_ok=True)
            server_spec["agent_home"] = str(home)
        try:
            mandate = Mandate.from_dict(server_spec)
            session = mandate.session(isolation=self.isolation)
        except MandateError as e:
            shutil.rmtree(workspace.parent, ignore_errors=True)
            raise _ApiError(400, "invalid_mandate", str(e))

        hs = _HostedSession(
            session_id=session_id, tenant_id=account.tenant_id,
            region=self.region, mandate_spec=server_spec,
            workspace=workspace, session=session)
        with self._lock:
            self._sessions[session_id] = hs
        account.note_session()
        self._save_state()
        return {
            "session_id": session_id,
            "tenant_id": account.tenant_id,
            "region": self.region,
            "isolation": session.isolation,
            "mandate": server_spec,
            "billing": account.snapshot(),
        }

    def _owned(self, account: BillingAccount,
               session_id: str) -> _HostedSession:
        hs = self._sessions.get(session_id)
        # Cross-tenant access is indistinguishable from absence:
        # session ids are unguessable, and existence itself is
        # tenant-private information.
        if hs is None or hs.tenant_id != account.tenant_id:
            raise _ApiError(404, "not_found", "no such session")
        return hs

    def _bill_delta(self, account: BillingAccount,
                    hs: _HostedSession) -> dict:
        total = hs.session.usage()["exec_seconds"]
        delta = total - hs.billed_exec_seconds
        if delta > 0:
            hs.billed_exec_seconds = total
            return account.charge(delta)
        return account.snapshot()

    def exec(self, account: BillingAccount, session_id: str,
             payload: dict) -> dict:
        from .kernel import CapabilityDenied

        hs = self._owned(account, session_id)
        argv = payload.get("argv")
        if not isinstance(argv, list) or not argv or not all(
                isinstance(a, str) for a in argv):
            raise _ApiError(400, "invalid_argv",
                            "'argv' must be a non-empty string list")
        with hs.lock:
            if hs.closed:
                raise _ApiError(409, "session_closed",
                                "session is closed; create a new one")
            if account.budget_exhausted():
                raise _ApiError(
                    402, "budget_exceeded",
                    "monthly budget cap reached; execution stopped "
                    "before running, nothing was charged",
                    {"billing": account.snapshot(),
                     "receipts": hs.session.receipts})
            try:
                out = hs.session.shell(argv)
            except CapabilityDenied as e:
                billing = self._bill_delta(account, hs)
                raise _ApiError(
                    403, "capability_denied", str(e),
                    {"billing": billing,
                     "receipt": hs.session.receipts[-1],
                     "receipts": hs.session.receipts})
            billing = self._bill_delta(account, hs)
            return {
                "session_id": session_id,
                "stdout": out.value,
                "labels": sorted(out.labels),
                "returncode": hs.session.executor.last_returncode,
                "isolation": hs.session.isolation,
                "usage": hs.session.usage(),
                "receipt": hs.session.receipts[-1],
                "billing": billing,
            }

    def receipts(self, account: BillingAccount,
                 session_id: str) -> dict:
        hs = self._owned(account, session_id)
        with hs.lock:
            if hs.closed:
                return {"session_id": session_id,
                        "receipts": hs.final_receipts or [],
                        "receipt_head": hs.final_head,
                        "closed": True}
            return {"session_id": session_id,
                    "receipts": hs.session.receipts,
                    "receipt_head": hs.session.receipt_head(),
                    "receipts_ok": hs.session.verify_receipts(),
                    "closed": False}

    def session_usage(self, account: BillingAccount,
                      session_id: str) -> dict:
        hs = self._owned(account, session_id)
        with hs.lock:
            usage = (hs.session.usage() if not hs.closed else
                     {"exec_seconds": hs.billed_exec_seconds})
            return {"session_id": session_id, "usage": usage,
                    "billing": account.snapshot(),
                    "closed": hs.closed}

    def _close_session(self, hs: _HostedSession) -> None:
        with hs.lock:
            if hs.closed:
                return
            hs.session.close()
            hs.final_receipts = list(hs.session.receipts)
            hs.final_head = hs.session.receipt_head()
            hs.closed = True
        # Workspace files are deleted at close: hosted storage is
        # for the session, not an archive. Receipts (redacted at
        # append time) are what persist.
        shutil.rmtree(hs.workspace.parent, ignore_errors=True)

    def close_session(self, account: BillingAccount,
                      session_id: str) -> dict:
        hs = self._owned(account, session_id)
        with hs.lock:
            billing = self._bill_delta(account, hs)
        self._close_session(hs)
        self._save_state()
        return {"session_id": session_id, "closed": True,
                "receipts": hs.final_receipts,
                "receipt_head": hs.final_head,
                "billing": billing}


class _ApiError(Exception):
    def __init__(self, status, code, message, payload=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.payload = payload or {}


def _make_handler(server: HostedServer):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # keep test output clean
            pass

        def _send(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _auth(self, scope: str = "execute") -> BillingAccount:
            header = self.headers.get("Authorization", "")
            token = header[7:] if header.startswith("Bearer ") else None
            auth = server._authorize(token)
            if auth is None:
                raise _ApiError(401, "unauthorized",
                                "missing or invalid bearer token")
            account, scopes = auth
            if "admin" not in scopes and scope not in scopes:
                raise _ApiError(403, "insufficient_scope",
                                f"this API key lacks the {scope!r} "
                                "scope")
            return account

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_SYNC_BYTES * 2:
                raise _ApiError(413, "payload_too_large",
                                "request body too large")
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                raise _ApiError(400, "invalid_json",
                                "request body must be JSON")
            if not isinstance(body, dict):
                raise _ApiError(400, "invalid_json",
                                "request body must be a JSON object")
            return body

        def _route(self, method: str) -> None:
            try:
                path = self.path.split("?", 1)[0].rstrip("/") or "/"
                parts = [p for p in path.split("/") if p]
                if method == "GET" and path == "/v1/health":
                    return self._send(200, {
                        "ok": True, "region": server.region,
                        "service": "mandgrid-hosted-prototype",
                        "payment_mode": "mock"})
                if method == "POST" and path == "/v1/signup":
                    return self._send(201, server.signup(self._body()))
                if method == "POST" and path == "/v1/card":
                    account = self._auth("admin")
                    return self._send(200, server.register_card(
                        account, self._body()))
                if method == "POST" and path == "/v1/churn":
                    account = self._auth("admin")
                    return self._send(200, server.churn(account))
                if method == "POST" and path == "/v1/billing/collect":
                    account = self._auth("admin")
                    return self._send(200, server.collect_mock(account))
                if method == "POST" and path == "/v1/api-keys":
                    account = self._auth("admin")
                    return self._send(201, server.create_api_key(
                        account, self._body()))
                if method == "DELETE" and len(parts) == 3 \
                        and parts[:2] == ["v1", "api-keys"]:
                    account = self._auth("admin")
                    return self._send(200, server.revoke_api_key(
                        account, parts[2]))
                account = self._auth(
                    "usage" if method == "GET" else "execute")
                if method == "GET" and path == "/v1/usage":
                    return self._send(200, {
                        "billing": account.snapshot(),
                        "region": server.region})
                if method == "POST" and path == "/v1/budget":
                    account = self._auth("admin")
                    cap = self._body().get("budget_cap_usd")
                    if not isinstance(cap, (int, float)) or cap < 0:
                        raise _ApiError(
                            400, "invalid_budget",
                            "'budget_cap_usd' must be a number >= 0")
                    snap = account.set_budget_cap(cap)
                    server._save_state()
                    return self._send(200, {"billing": snap})
                if method == "POST" and path == "/v1/sessions":
                    return self._send(
                        201, server.create_session(account, self._body()))
                if len(parts) == 3 and parts[:2] == ["v1", "sessions"]:
                    sid = parts[2]
                    if method == "DELETE":
                        return self._send(
                            200, server.close_session(account, sid))
                if len(parts) == 4 and parts[:2] == ["v1", "sessions"]:
                    sid, action = parts[2], parts[3]
                    if method == "POST" and action == "exec":
                        return self._send(
                            200, server.exec(account, sid, self._body()))
                    if method == "GET" and action == "receipts":
                        return self._send(
                            200, server.receipts(account, sid))
                    if method == "GET" and action == "usage":
                        return self._send(
                            200, server.session_usage(account, sid))
                raise _ApiError(404, "not_found", f"no route {method} {path}")
            except _ApiError as e:
                self._send(e.status, {"error": {"code": e.code,
                                                "message": e.message},
                                      **e.payload})
            except Exception as e:  # never leak a stack to clients
                self._send(500, {"error": {"code": "internal",
                                           "message": str(e)}})

        do_GET = lambda self: self._route("GET")
        do_POST = lambda self: self._route("POST")
        do_DELETE = lambda self: self._route("DELETE")

    return Handler


# ---------------------------------------------------------------- client

class HostedClient:
    """Client for the hosted API (prototype and, later, production).

    The mandate dict and receipt dicts crossing this boundary are
    byte-for-byte the local formats: that identity is the product
    contract, and tests pin it.
    """

    def __init__(self, base_url: str, token: str, *,
                 timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(self, method: str, path: str,
                 payload: dict | None = None) -> dict:
        data = json.dumps(payload).encode() if payload is not None \
            else None
        req = urllib.request.Request(
            self.base_url + path, data=data, method=method,
            headers={"Authorization": f"Bearer {self.token}",
                     "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            body = json.loads(e.read() or b"{}")
            err = body.get("error") or {}
            raise HostedError(e.code, err.get("code", "http_error"),
                              err.get("message", str(e)), body)
        except urllib.error.URLError as e:
            raise HostedError(
                0, "unreachable",
                f"hosted endpoint {self.base_url} unreachable: {e}. "
                "Public hosted Mandgrid is not live yet; for the "
                "local prototype run `mandgrid hosted-serve`.")

    def health(self) -> dict:
        return self._request("GET", "/v1/health")

    def signup(self, identity_subject: str, *,
               identity_provider: str = "local") -> dict:
        """Create a hosted account at the stated price. Returns
        the tenant and first (admin) API key, shown once. A card
        must be registered before sessions run; nothing is
        charged until the free credit is exhausted."""
        result = self._request("POST", "/v1/signup", {
            "identity_provider": identity_provider,
            "identity_subject": identity_subject,
            "accept_price": True, "accept_terms": True})
        self.token = result["api_key"]
        return result

    def register_card(self, payment_method_ref: str) -> dict:
        return self._request("POST", "/v1/card",
                             {"payment_method_ref": payment_method_ref})

    def churn(self) -> dict:
        return self._request("POST", "/v1/churn", {})

    def collect_mock(self) -> dict:
        return self._request("POST", "/v1/billing/collect", {})

    def create_api_key(self, scopes: list) -> dict:
        return self._request("POST", "/v1/api-keys",
                             {"scopes": scopes})

    def revoke_api_key(self, key_id: str) -> dict:
        return self._request("DELETE", f"/v1/api-keys/{key_id}")

    def usage(self) -> dict:
        return self._request("GET", "/v1/usage")

    def set_budget(self, cap_usd: float) -> dict:
        return self._request("POST", "/v1/budget",
                             {"budget_cap_usd": cap_usd})

    def create_session(self, spec: dict, *, files: dict | None = None,
                       region: str | None = None) -> dict:
        payload = {"mandate": spec,
                   "files": collect_workspace_files(spec)
                   if files is None else files}
        if region:
            payload["region"] = region
        return self._request("POST", "/v1/sessions", payload)

    def exec(self, session_id: str, argv: list[str]) -> dict:
        return self._request(
            "POST", f"/v1/sessions/{session_id}/exec", {"argv": argv})

    def receipts(self, session_id: str) -> dict:
        return self._request("GET", f"/v1/sessions/{session_id}/receipts")

    def session_usage(self, session_id: str) -> dict:
        return self._request("GET", f"/v1/sessions/{session_id}/usage")

    def close_session(self, session_id: str) -> dict:
        return self._request("DELETE", f"/v1/sessions/{session_id}")

    def run(self, spec: dict, argv: list[str], *,
            region: str | None = None) -> dict:
        """One-shot: create session, exec, close. Returns the exec
        result plus final receipts/billing from close."""
        created = self.create_session(spec, region=region)
        sid = created["session_id"]
        try:
            result = self.exec(sid, argv)
        finally:
            closed = self.close_session(sid)
        result["session_id"] = sid
        result["region"] = created["region"]
        result["mandate"] = created["mandate"]
        result["receipts"] = closed["receipts"]
        result["receipt_head"] = closed["receipt_head"]
        result["billing"] = closed["billing"]
        return result


def client_from_env() -> HostedClient:
    """CLI wiring: MANDGRID_HOSTED_URL / MANDGRID_API_KEY.

    Defaults point at the local prototype (`mandgrid hosted-serve`)
    because public hosted Mandgrid is not live; the CLI says so
    instead of pretending otherwise.
    """
    return HostedClient(
        os.environ.get("MANDGRID_HOSTED_URL", "http://127.0.0.1:8765"),
        os.environ.get("MANDGRID_API_KEY", "mandgrid-dev-token"))


def serve_dev(host: str = "127.0.0.1", port: int = 8765) -> int:
    """Run the local prototype server with one dev tenant.

    Localhost-only by default and mock billing: this exists so
    `mandgrid run --hosted` can be exercised end to end before
    any real deployment (which needs user approval: cloud spend,
    domain, payment provider, legal -- see HOSTED.md).
    """
    token = os.environ.get("MANDGRID_API_KEY", "mandgrid-dev-token")
    state = os.environ.get(
        "MANDGRID_HOSTED_STATE",
        str(Path.home() / ".mandgrid" / "hosted-state.json"))
    server = HostedServer(tenants={token: {"tenant_id": "dev"}},
                          state_path=state)
    server.start(host, port)
    print(f"[mandgrid] hosted prototype at {server.url} "
          f"(region {server.region}, payment_mode=mock)")
    print("[mandgrid] this is a local prototype, not public hosted "
          "Mandgrid. Ctrl-C to stop.")
    print(f"[mandgrid] try: MANDGRID_HOSTED_URL={server.url} "
          "mandgrid run --hosted -- echo hello")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0
