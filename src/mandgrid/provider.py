"""Provider-side verification: the two-sided half of Mandgrid.

Stage 3 of the platform roadmap (PLATFORM.md §2.4/§3): an API/MCP
provider accepts requests from external agents only when the agent
presents proof that it acts inside a mandate. The provider does not
trust the agent, the agent's framework, or a bearer API key; it
verifies, per request:

- the delegation chain (Ed25519 signatures, issuer/subject linkage,
  attenuation at every step, expiry) against a pinned trust root,
- that the leaf mandate actually covers *this* provider and *this*
  action (host grant, MCP server/tool grant),
- revocation (signed records, checked per request),
- budget (a provider-side ledger keyed by mandate id; the cap comes
  from the leaf mandate's host budget, else its call budget),
- replay (short-lived, single-use, request-bound presentation),
- reputation (optional score lookup for the subject/root, with a
  provider-set floor).

Presentation tokens come in two disclosure modes:

- ``chain`` mode: the token embeds the full delegation chain. The
  provider verifies everything offline. Cost: the provider sees the
  mandate specs (workspace path, path grants, command allowlist).
  Fine for a provider the agent already works with; too much for a
  stranger.
- ``attested`` mode: a Mandgrid attestor (the hosted verifier) has
  seen the chain and signs a minimal claims set instead: mandate id,
  subject, root issuer, provider, action scope, budget cap, expiry,
  chain hash, receipt head. The provider verifies one signature and
  learns nothing about the agent's workspace or other grants. This
  mode is also the business: verification is the metered product
  ($0.005/verification hypothesis, PLATFORM.md §3), and the attestor
  is where revocation/reputation data accumulates -- the network
  asset a provider cannot reproduce by in-housing a checker.

Receipts: the token binds the agent session's receipt head
(length + head hash + chain hash), so a provider decision can later
be tied to the exact execution record. With ``receipt_checkpoint``
the head is additionally committed under an Ed25519 checkpoint
(mandgrid.anchor) that any third party can verify against the
receipts with only the signer's public key; providers can pin
trusted checkpoint signers and require a checkpoint per request.
Receipt bodies still stay local unless disclosed for audit or
reputation (mandgrid.reputation counts anchored batches).

Honest limits:
- Budget enforcement is per-provider ledger. The same mandate
  presented to N providers can spend its cap N times unless
  providers share state through the attestor (attested mode is the
  path to a shared ledger; this module's ledger is local).
- Revocation freshness is bounded by the provider's registry copy
  (chain mode) or token TTL (attested mode, capped at 120s here).
- Reputation is computed by mandgrid.reputation from anchored
  receipts + provider outcomes; this verifier only enforces the
  floor. A ReputationBook is callable with the expected signature
  and returns the prior score (not None) for unknown identities.
- Pure-Python Ed25519 verify is ~6ms per signature; a depth-3 chain
  is ~18ms. Production verification wants a native implementation
  and chain-result caching keyed by chain hash (implemented here:
  verified chains are cached, revocation/budget/replay still run
  per request).
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import secrets as _secrets
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import ed25519
from .delegation import (DelegatedMandate, Identity, RevocationRegistry,
                         _canonical, chain_hash, verify_chain)
from .anchor import verify_checkpoint
from .kernel import compile_mandate

PRESENTATION_HEADER = "X-Mandgrid-Presentation"
VERIFICATION_PRICE_USD = 0.005  # hypothesis, PLATFORM.md §3
MAX_ATTESTED_TTL = 120.0


class ProviderError(Exception):
    """A presentation that cannot even be constructed/parsed."""


def _request_hash(action: dict, body: bytes | None) -> str:
    return hashlib.sha256(
        _canonical({"action": action,
                    "body_sha256": hashlib.sha256(body or b"")
                    .hexdigest()})).hexdigest()


def _action_scope_ok(caps, provider_host: str, action: dict) -> str | None:
    """None if the leaf mandate covers this action at this provider."""
    if provider_host.lower() not in caps.hosts:
        return f"mandate does not grant host {provider_host}"
    kind = action.get("kind")
    if kind == "http":
        if not action.get("method") or not action.get("path"):
            return "http action needs method and path"
        return None
    if kind == "mcp":
        server, tool = action.get("server"), action.get("tool")
        if not server or not tool:
            return "mcp action needs server and tool"
        if caps.mcp_servers is not None \
                and server not in caps.mcp_servers:
            return f"mandate does not grant mcp server {server}"
        if caps.mcp_tools is not None \
                and tool not in caps.mcp_tools.get(server, frozenset()):
            return f"mandate does not grant mcp tool {server}/{tool}"
        return None
    return f"unknown action kind {kind!r}"


def _budget_cap(caps, provider_host: str) -> int:
    host_cap = caps.host_budgets.get(provider_host.lower())
    if host_cap is not None:
        return min(host_cap, caps.budget_calls)
    return caps.budget_calls


# ---------------------------------------------------------------- agent side

def make_presentation(delegated: DelegatedMandate, *,
                      subject: Identity, provider_id: str,
                      provider_host: str, action: dict,
                      amount_units: int = 1,
                      body: bytes | None = None,
                      ttl_seconds: float = 60.0,
                      receipt_head: dict | None = None,
                      receipt_checkpoint: dict | None = None,
                      attestor: Identity | None = None,
                      now: float | None = None) -> dict:
    """Build a signed presentation token for one provider request.

    ``subject`` must be the leaf mandate's holder. With ``attestor``
    the token carries attestor-signed minimal claims instead of the
    chain (in production the attestor is the hosted verifier and
    signs after checking the chain itself; here the caller supplies
    the identity so the protocol can be exercised locally).
    """
    if subject.public_key_hex != delegated.subject_pk:
        raise ProviderError(
            "presenter is not the leaf mandate holder")
    if isinstance(amount_units, bool) \
            or not isinstance(amount_units, int) or amount_units <= 0:
        raise ProviderError("amount_units must be a positive integer")
    if isinstance(ttl_seconds, bool) \
            or not isinstance(ttl_seconds, (int, float)) \
            or not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
        raise ProviderError("ttl_seconds must be finite and positive")
    now = time.time() if now is None else now
    caps = compile_mandate(delegated.spec, now=now,
                           require_workspace=False)
    scope_problem = _action_scope_ok(caps, provider_host, action)
    if scope_problem:
        raise ProviderError(
            f"cannot present outside mandate: {scope_problem}")
    if attestor is not None and ttl_seconds > MAX_ATTESTED_TTL:
        raise ProviderError(
            f"attested presentations are capped at "
            f"{MAX_ATTESTED_TTL:.0f}s TTL (revocation freshness)")
    if receipt_checkpoint is not None:
        problems = verify_checkpoint(receipt_checkpoint)
        if problems:
            raise ProviderError(
                "receipt checkpoint does not verify: "
                + "; ".join(problems[:3]))
        checkpoint_head = {
            "length": receipt_checkpoint["length"],
            "head_hash": receipt_checkpoint["head_hash"]}
        if receipt_head is not None and (
                receipt_head.get("length") != checkpoint_head["length"]
                or receipt_head.get("head_hash")
                != checkpoint_head["head_hash"]):
            raise ProviderError(
                "receipt_head does not match receipt_checkpoint")
        receipt_head = checkpoint_head
        if receipt_checkpoint.get("mandate_id") not in (
                None, delegated.mandate_id):
            raise ProviderError(
                "receipt checkpoint is for another mandate")
        if receipt_checkpoint.get("chain_hash") not in (
                None, delegated.chain_hash):
            raise ProviderError(
                "receipt checkpoint is for another delegation chain")
        if receipt_checkpoint.get("subject") not in (
                None, delegated.subject_pk):
            raise ProviderError(
                "receipt checkpoint is for another subject")
    # Ancestor budget caps: the provider ledger must draw every
    # ancestor, or sibling children each spend the parent cap
    # (red-team round 2). Caps are per-link host budgets.
    ancestors = []
    for link in delegated.chain:
        link_caps = compile_mandate(link["spec"], now=now,
                                    require_workspace=False)
        ancestors.append({
            "mandate_id": link["mandate_id"],
            "budget_cap_units": _budget_cap(link_caps,
                                            provider_host)})
    nonce = _secrets.token_hex(16)
    issued_at = round(now, 3)
    expires_at = round(now + ttl_seconds, 3)
    request_hash = _request_hash(action, body)
    claims = {
        "mandate_id": delegated.mandate_id,
        "subject": delegated.subject_pk,
        "leaf_issuer": delegated.issuer_pk,
        "root_issuer": delegated.chain[0]["issuer"],
        "chain_hash": delegated.chain_hash,
        "chain_depth": delegated.depth,
        "budget_cap_units": _budget_cap(caps, provider_host),
        "ancestors": ancestors,
        "mandate_expires_at": caps.expires_at,
        # The attestor signs claims; everything the presenter
        # could otherwise mutate after attestation (action,
        # amount, host, nonce, times) is therefore bound inside
        # claims and cross-checked by the verifier.
        "presented": {
            "provider_id": provider_id,
            "provider_host": provider_host.lower(),
            "action": action,
            "amount_units": amount_units,
            "request_hash": request_hash,
            "nonce": nonce,
            "issued_at": issued_at,
            "expires_at": expires_at,
        },
        "receipt_head": (
            {"length": receipt_head.get("length"),
             "head_hash": receipt_head.get("head_hash")}
            if receipt_head else None),
        "receipt_checkpoint": receipt_checkpoint,
    }
    body_obj = {
        "v": 1,
        "mode": "attested" if attestor else "chain",
        "provider_id": provider_id,
        "provider_host": provider_host.lower(),
        "action": action,
        "amount_units": amount_units,
        "request_hash": request_hash,
        "nonce": nonce,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "claims": claims,
    }
    if attestor is not None:
        body_obj["attestor"] = attestor.public_key_hex
        body_obj["attestation"] = attestor.sign(
            _canonical({"claims": claims,
                        "provider_id": provider_id,
                        "expires_at": body_obj["expires_at"]}
                       )).hex()
    else:
        body_obj["chain"] = delegated.chain
    token = dict(body_obj)
    token["signature"] = subject.sign(_canonical(body_obj)).hex()
    return token


def encode_presentation(token: dict) -> str:
    return base64.urlsafe_b64encode(
        json.dumps(token, separators=(",", ":")).encode()
    ).decode()


def decode_presentation(encoded: str) -> dict:
    # Strict JSON: duplicate keys (parser disagreement) and
    # NaN/Infinity constants (non-finite times) are refused at
    # the transport boundary, and token size is capped.
    if not isinstance(encoded, str) or len(encoded) > 1_000_000:
        raise ProviderError("presentation too large")

    def _no_dupes(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate key {k!r}")
            obj[k] = v
        return obj

    def _no_constants(name):
        raise ValueError(f"non-finite constant {name}")

    try:
        return json.loads(
            base64.urlsafe_b64decode(encoded.encode()),
            object_pairs_hook=_no_dupes,
            parse_constant=_no_constants)
    except Exception as e:
        raise ProviderError(f"unparsable presentation: {e}") from e


# ---------------------------------------------------------------- provider side

@dataclass
class VerificationDecision:
    allowed: bool
    reasons: list = field(default_factory=list)
    mandate_id: str | None = None
    subject: str | None = None
    amount_units: int = 0
    budget_remaining_units: int | None = None
    mode: str | None = None
    verification_id: str = ""
    charge_usd: float = 0.0
    latency_ms: float = 0.0
    reputation_score: float | None = None
    receipt_checkpoint_verified: bool = False

    def to_dict(self) -> dict:
        return {"allowed": self.allowed, "reasons": self.reasons,
                "mandate_id": self.mandate_id,
                "subject": self.subject,
                "amount_units": self.amount_units,
                "budget_remaining_units":
                    self.budget_remaining_units,
                "mode": self.mode,
                "verification_id": self.verification_id,
                "charge_usd": self.charge_usd,
                "latency_ms": round(self.latency_ms, 3),
                "reputation_score": self.reputation_score,
                "receipt_checkpoint_verified":
                    self.receipt_checkpoint_verified}


class ProviderVerifier:
    """What a provider embeds (a few lines) to accept mandated agents.

    ``trusted_roots``: issuer public keys (hex) whose mandates this
    provider accepts. ``trusted_attestors``: attestor keys for
    attested mode. ``registry``: revocation records. ``reputation``:
    callable(subject_pk, root_issuer_pk) -> float in [0,1] or None
    for unknown; ``min_reputation`` floor (unknown scores pass only
    if ``allow_unknown_reputation``).
    """

    def __init__(self, *, provider_id: str, provider_host: str,
                 trusted_roots=(), trusted_attestors=(),
                 registry: RevocationRegistry | None = None,
                 reputation=None, min_reputation: float = 0.0,
                 allow_unknown_reputation: bool = True,
                 trusted_checkpoint_signers=(),
                 trusted_anchors=(),
                 require_receipt_checkpoint: bool = False,
                 price_usd: float = VERIFICATION_PRICE_USD):
        self.provider_id = provider_id
        self.provider_host = provider_host.lower()
        self.trusted_roots = {r.hex() if isinstance(r, bytes) else r
                              for r in trusted_roots}
        self.trusted_attestors = {
            a.hex() if isinstance(a, bytes) else a
            for a in trusted_attestors}
        self.registry = registry or RevocationRegistry()
        self.reputation = reputation
        self.min_reputation = min_reputation
        self.allow_unknown_reputation = allow_unknown_reputation
        self.trusted_checkpoint_signers = {
            k.hex() if isinstance(k, bytes) else k
            for k in trusted_checkpoint_signers}
        self.trusted_anchors = {
            k.hex() if isinstance(k, bytes) else k
            for k in trusted_anchors}
        self.require_receipt_checkpoint = require_receipt_checkpoint
        self.price_usd = price_usd
        self._lock = threading.Lock()
        self._spent: dict[str, int] = {}       # mandate_id -> units
        self._nonces: dict[str, float] = {}    # nonce -> expiry
        self._chain_cache: dict[str, list] = {}  # chain_hash -> problems
        self.verifications = 0
        self.charges_usd = 0.0

    # -- budget ledger (provider-local; see module limits) ----------
    def spent_units(self, mandate_id: str) -> int:
        with self._lock:
            return self._spent.get(mandate_id, 0)

    def verify(self, token: dict, *, action: dict,
               body: bytes | None = None,
               now: float | None = None) -> VerificationDecision:
        started = time.perf_counter()
        now = time.time() if now is None else now
        decision = self._verify(token, action=action, body=body, now=now)
        decision.latency_ms = (time.perf_counter() - started) * 1000
        decision.verification_id = hashlib.sha256(
            _canonical({"nonce": token.get("nonce"),
                        "provider": self.provider_id,
                        "at": round(now, 3)})).hexdigest()[:32]
        # Metering: every presentation that reaches verification is
        # a billable verification, allowed or not -- the provider is
        # paying for the check, not the outcome. (Pricing hypothesis;
        # abuse-pricing is a policy knob, not a protocol property.)
        decision.charge_usd = self.price_usd
        with self._lock:
            self.verifications += 1
            self.charges_usd = round(self.charges_usd + self.price_usd, 6)
        return decision

    def _deny(self, reasons, **kw) -> VerificationDecision:
        return VerificationDecision(allowed=False, reasons=reasons, **kw)

    def _verify(self, token, *, action, body, now):
        if not isinstance(token, dict) or token.get("v") != 1 \
                or isinstance(token.get("v"), bool):
            return self._deny(["malformed presentation"])
        claims = token.get("claims") or {}
        if not isinstance(claims, dict):
            return self._deny(["malformed claims"])
        # Type confusion must deny, never crash or compare False
        # against every bound (NaN expiry / list nonce / bool
        # amount -- red-team round 2).
        for field in ("issued_at", "expires_at"):
            value = token.get(field)
            if isinstance(value, bool) \
                    or not isinstance(value, (int, float)) \
                    or not math.isfinite(value):
                return self._deny(
                    [f"presentation {field} is not a finite number"])
        if not isinstance(token.get("nonce"), str) \
                or not token["nonce"]:
            return self._deny(["presentation nonce missing/invalid"])
        for field in ("mandate_id", "subject", "root_issuer"):
            if not isinstance(claims.get(field), str) \
                    or not claims[field]:
                return self._deny([f"claims {field} missing/invalid"])
        base = {"mandate_id": claims.get("mandate_id"),
                "subject": claims.get("subject"),
                "amount_units": token.get("amount_units", 0),
                "mode": token.get("mode")}
        reasons = []
        if token.get("provider_id") != self.provider_id:
            reasons.append("presentation is for another provider")
        if token.get("provider_host") != self.provider_host:
            reasons.append("presentation host mismatch")
        if token.get("action") != action:
            reasons.append("presentation action does not match request")
        if token.get("request_hash") != _request_hash(action, body):
            reasons.append("request hash mismatch (body/action altered)")
        if now > float(token.get("expires_at", 0)):
            reasons.append("presentation expired")
        if float(token.get("issued_at", 0)) > now + 30:
            reasons.append("presentation issued in the future")
        amount = token.get("amount_units")
        if isinstance(amount, bool) or not isinstance(amount, int) \
                or amount <= 0:
            reasons.append("invalid amount_units")
        if reasons:
            return self._deny(reasons, **base)

        # Presenter signature over everything except itself.
        signed = {k: v for k, v in token.items() if k != "signature"}
        try:
            sig_ok = ed25519.verify(
                bytes.fromhex(claims["subject"]),
                _canonical(signed),
                bytes.fromhex(token.get("signature", "")))
        except Exception:
            sig_ok = False
        if not sig_ok:
            return self._deny(["bad presenter signature"], **base)

        mode = token.get("mode")
        if mode == "chain":
            problem = self._verify_chain_mode(token, claims, action, now)
        elif mode == "attested":
            problem = self._verify_attested_mode(token, claims, now)
        else:
            problem = f"unknown presentation mode {mode!r}"
        if problem:
            return self._deny([problem], **base)

        # Revocation: chain mode checks the full chain; attested
        # mode checks records against the claimed root issuer and
        # relies on the short TTL for ancestor revocations the
        # attestor saw after issuance.
        if mode == "chain":
            record = self.registry.revocation_for(token["chain"])
            if record is not None:
                return self._deny(
                    [f"mandate revoked: {record.get('reason')}"], **base)
        else:
            for record in self.registry.records():
                if record.get("mandate_id") != claims["mandate_id"]:
                    continue
                if record.get("revoked_by") not in (
                        claims["root_issuer"], claims.get("leaf_issuer"),
                        claims["subject"]):
                    continue
                rec_body = {k: record.get(k) for k in
                            ("v", "mandate_id", "revoked_by",
                             "revoked_at", "reason")}
                try:
                    ok = ed25519.verify(
                        bytes.fromhex(record["revoked_by"]),
                        _canonical(rec_body),
                        bytes.fromhex(record.get("signature", "")))
                except Exception:
                    ok = False
                if ok:
                    return self._deny(
                        [f"mandate revoked: {record.get('reason')}"],
                        **base)

        # Receipt checkpoint: the head claim must be committed
        # under a trusted Ed25519 checkpoint bound to this mandate.
        checkpoint = claims.get("receipt_checkpoint")
        checkpoint_verified = False
        if checkpoint is None:
            if self.require_receipt_checkpoint:
                return self._deny(
                    ["receipt checkpoint required"], **base)
        else:
            problems = verify_checkpoint(
                checkpoint,
                trusted_signers=self.trusted_checkpoint_signers or None,
                trusted_anchors=self.trusted_anchors or None)
            if problems:
                return self._deny(
                    ["receipt checkpoint invalid: "
                     + "; ".join(problems[:3])], **base)
            head = claims.get("receipt_head") or {}
            if checkpoint.get("length") != head.get("length") \
                    or checkpoint.get("head_hash") != head.get("head_hash"):
                return self._deny(
                    ["receipt checkpoint does not match receipt head"],
                    **base)
            for field, claim in (("mandate_id", "mandate_id"),
                                 ("chain_hash", "chain_hash"),
                                 ("subject", "subject")):
                if checkpoint.get(field) not in (None, claims.get(claim)):
                    return self._deny(
                        [f"receipt checkpoint {field} mismatch"], **base)
            checkpoint_verified = True
        base["receipt_checkpoint_verified"] = checkpoint_verified

        # Reputation floor. A ReputationBook returns the prior
        # score for unknown identities, so fresh Sybils are denied
        # by the floor rather than passed as unknown.
        if self.reputation is not None:
            score = self.reputation(claims["subject"],
                                    claims["root_issuer"])
            if isinstance(score, dict):
                score = score.get("score")
            base["reputation_score"] = score
            if score is None:
                if not self.allow_unknown_reputation:
                    return self._deny(
                        ["unknown reputation"], **base)
            elif isinstance(score, bool) \
                    or not isinstance(score, (int, float)) \
                    or not math.isfinite(score):
                return self._deny(["invalid reputation score"], **base)
            elif score < self.min_reputation:
                return self._deny(
                    [f"reputation {score:.2f} below floor "
                     f"{self.min_reputation:.2f}"], **base)

        # Replay + budget, atomically: a nonce is consumed only by
        # an otherwise-valid presentation, and budget is drawn in
        # the same critical section so concurrent requests cannot
        # overspend the cap.
        cap = claims.get("budget_cap_units")
        if isinstance(cap, bool) or not isinstance(cap, int) \
                or cap <= 0:
            return self._deny(["invalid budget cap claim"], **base)
        # Draw every ancestor cap, not just the leaf: sibling
        # children must not each spend the parent cap. Chain mode
        # derives ancestors from the verified chain; attested
        # mode from the attestor-signed claims.
        if mode == "chain":
            draws = []
            for link in token["chain"]:
                try:
                    link_caps = compile_mandate(
                        link["spec"], now=now,
                        require_workspace=False)
                except Exception:
                    return self._deny(
                        ["ancestor mandate does not compile"], **base)
                draws.append((link["mandate_id"],
                              _budget_cap(link_caps,
                                          self.provider_host)))
        else:
            ancestors = claims.get("ancestors")
            if not isinstance(ancestors, list) or not ancestors \
                    or ancestors[-1].get("mandate_id") \
                    != claims["mandate_id"] \
                    or ancestors[-1].get("budget_cap_units") != cap:
                return self._deny(
                    ["attested claims lack ancestor budget caps"],
                    **base)
            draws = []
            for entry in ancestors:
                if not isinstance(entry, dict) \
                        or not isinstance(entry.get("mandate_id"), str) \
                        or isinstance(entry.get("budget_cap_units"),
                                      bool) \
                        or not isinstance(
                            entry.get("budget_cap_units"), int) \
                        or entry["budget_cap_units"] <= 0:
                    return self._deny(
                        ["invalid ancestor budget cap claim"], **base)
                draws.append((entry["mandate_id"],
                              entry["budget_cap_units"]))
        with self._lock:
            self._nonces = {n: exp for n, exp in self._nonces.items()
                            if exp >= now}  # token valid at t==expires_at, so its nonce must survive that instant
            if token["nonce"] in self._nonces:
                return self._deny(["replayed presentation"], **base)
            for mandate_id, ancestor_cap in draws:
                spent = self._spent.get(mandate_id, 0)
                if spent + amount > ancestor_cap:
                    return self._deny(
                        [f"budget exceeded at {mandate_id[:8]}: "
                         f"{spent}+{amount} > cap {ancestor_cap}"],
                        budget_remaining_units=max(
                            0, cap - self._spent.get(
                                claims["mandate_id"], 0)), **base)
            self._nonces[token["nonce"]] = float(token["expires_at"])
            for mandate_id, _ancestor_cap in draws:
                self._spent[mandate_id] = \
                    self._spent.get(mandate_id, 0) + amount
            remaining = cap - self._spent[claims["mandate_id"]]
        return VerificationDecision(
            allowed=True, reasons=[], budget_remaining_units=remaining,
            **base)

    def _verify_chain_mode(self, token, claims, action, now):
        chain = token.get("chain")
        if not isinstance(chain, list) or not chain:
            return "chain mode without a chain"
        if chain_hash(chain) != claims.get("chain_hash"):
            return "claims chain_hash does not match presented chain"
        leaf = chain[-1]
        if leaf.get("mandate_id") != claims.get("mandate_id"):
            return "claims mandate_id does not match leaf"
        if leaf.get("subject") != claims.get("subject"):
            return "claims subject does not match leaf holder"
        if leaf.get("issuer") != claims.get("leaf_issuer"):
            return "claims leaf_issuer does not match leaf"
        if chain[0].get("issuer") != claims.get("root_issuer"):
            return "claims root_issuer does not match chain root"
        if claims["root_issuer"] not in self.trusted_roots:
            return "root issuer is not trusted by this provider"
        # Cache the expensive part (signatures + attenuation) by
        # chain hash; expiry is re-checked per request below.
        problems = self._chain_cache.get(claims["chain_hash"])
        if problems is None:
            problems = verify_chain(chain, claims["root_issuer"],
                                    now=leaf["issued_at"])
            with self._lock:
                self._chain_cache[claims["chain_hash"]] = problems
        if problems:
            return "chain verification failed: " + "; ".join(problems)
        try:
            caps = compile_mandate(leaf["spec"], now=now,
                                   require_workspace=False)
        except Exception as e:
            return f"leaf mandate does not compile / expired: {e}"
        scope = _action_scope_ok(caps, self.provider_host, action)
        if scope:
            return f"outside mandate: {scope}"
        if claims.get("budget_cap_units") != _budget_cap(
                caps, self.provider_host):
            return "budget cap claim does not match leaf mandate"
        return None

    def _verify_attested_mode(self, token, claims, now):
        attestor = token.get("attestor")
        if attestor not in self.trusted_attestors:
            return "attestor is not trusted by this provider"
        if float(token["expires_at"]) - float(token["issued_at"]) \
                > MAX_ATTESTED_TTL:
            return "attested presentation TTL too long"
        if float(token["issued_at"]) > now + 5:
            # The generic +30s skew would stretch the 120s
            # revocation-freshness bound to 150s.
            return "attested presentation issued in the future"
        attested = {"claims": claims,
                    "provider_id": token["provider_id"],
                    "expires_at": token["expires_at"]}
        try:
            ok = ed25519.verify(
                bytes.fromhex(attestor), _canonical(attested),
                bytes.fromhex(token.get("attestation", "")))
        except Exception:
            ok = False
        if not ok:
            return "bad attestation signature"
        # The attestation covers claims only, so the presented
        # request itself must be bound inside claims; otherwise
        # the holder can mutate action/amount/host after
        # attestation and sign the mutation themselves.
        presented = claims.get("presented")
        if not isinstance(presented, dict):
            return "attested claims do not bind the presented request"
        for field in ("provider_id", "provider_host", "action",
                      "amount_units", "request_hash", "nonce",
                      "issued_at", "expires_at"):
            if presented.get(field) != token.get(field):
                return (f"presented {field} does not match "
                        "attested claims")
        mandate_expires = claims.get("mandate_expires_at")
        if isinstance(mandate_expires, bool) \
                or not isinstance(mandate_expires, (int, float)) \
                or not math.isfinite(mandate_expires):
            return "attested mandate expiry is not finite"
        if now > mandate_expires:
            return "mandate expired"
        return None


# ---------------------------------------------------------------- fake provider

class FakeProviderServer:
    """A minimal provider API that accepts only mandated agents.

    POST /v1/orders and POST /v1/mcp/<server>/<tool> require a
    presentation header bound to the exact action + body. This is
    the integration shape a real provider copies: verify in
    middleware, then handle the request.
    """

    def __init__(self, verifier: ProviderVerifier,
                 host: str = "127.0.0.1", port: int = 0):
        self.verifier = verifier
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                if self.path.startswith("/v1/mcp/"):
                    parts = self.path.split("/")
                    action = {"kind": "mcp", "server": parts[3],
                              "tool": parts[4]} if len(parts) == 5 \
                        else {"kind": "mcp"}
                else:
                    action = {"kind": "http", "method": "POST",
                              "path": self.path}
                encoded = self.headers.get(PRESENTATION_HEADER)
                if not encoded:
                    return self._reply(401, {
                        "error": "mandate presentation required"})
                try:
                    token = decode_presentation(encoded)
                except ProviderError as e:
                    return self._reply(400, {"error": str(e)})
                decision = outer.verifier.verify(
                    token, action=action, body=body)
                if not decision.allowed:
                    return self._reply(403, {
                        "error": "mandate verification failed",
                        "decision": decision.to_dict()})
                return self._reply(200, {
                    "ok": True, "action": action,
                    "decision": decision.to_dict()})

            def _reply(self, code, obj):
                payload = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self._server = ThreadingHTTPServer((host, port), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True)

    def start(self) -> "FakeProviderServer":
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
