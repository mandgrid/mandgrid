"""Agent commerce: spending mandates + transaction authorization.

Stage 4 of the platform roadmap (PLATFORM.md §2.4/§3): agents that
spend money. The execution substrate already bounds what an agent
can *do*; this layer bounds what it can *buy*, and it is where the
take-rate lives (10-50 bps hypothesis, PLATFORM.md §3).

A mandate may carry a ``spend`` grant (kernel.SpendGrant): currency,
lifetime total cap, per-transaction cap, an autonomous approval
threshold, and exact merchant/category allowlists, all in integer
minor units. Delegation attenuates spend like every other dimension
(delegation.check_attenuation): a child can only spend less, at
fewer merchants, in fewer categories, with a lower autonomous
threshold. Dropping spend entirely is narrowing; inventing it is
widening and is refused at delegation and at chain verification.

Transaction protocol (two-phase, like card auth/capture):

1. The agent mints a purchase presentation: one merchant, one
   category, one amount, bound by signature to the leaf mandate
   holder, embedding the delegation chain. Above the approval
   threshold it must also carry the root issuer's (owner's)
   countersignature for exactly this purchase.
2. ``CommerceAuthorizer.authorize`` verifies chain signatures +
   attenuation, scope at *every* link, revocation, reputation
   floor, approval, replay, and then -- atomically, under one lock
   -- reserves the amount against the shared ledger. The ledger is
   keyed by every ancestor mandate id, so sibling sub-agents and
   purchases at different merchants all draw the same parent cap.
   This is the shared-ledger answer to the provider layer's
   per-provider budget limit (provider.py): one authorizer sees
   every merchant, so the cap cannot be spent N times at N shops.
3. The merchant verifies the authorizer-signed authorization
   (amount, merchant, expiry) before executing, then captures.
   Capture settles the reservation and books the bps fee (paid by
   the merchant out of the amount; the principal is charged exactly
   the presented amount, so mandate caps are never exceeded by
   fees). Void/expiry releases the reservation.
4. The evidence bundle -- chain, presentation, authorization,
   merchant receipt, settlement -- is third-party verifiable with
   only public keys (``verify_evidence_bundle``): a dispute is
   settled by checking signatures and scope, not by trusting logs.

Idempotency: a retry mints a fresh presentation with the same
idempotency key and gets the existing authorization back without a
second reservation. Replaying the exact same presentation (nonce)
is refused. Capture is idempotent; void after capture is refused.

Honest limits:
- This is a protocol + local authorizer, not a payment rail. No
  card network, bank, stablecoin, KYC/AML, tax, chargeback, or
  consumer-protection machinery exists here; connecting one is a
  regulated, contractual step (approval matter, see
  mandgrid-infra/commerce/COMMERCE.md).
- The authorizer is a trusted, stateful party by design: it holds
  the shared ledger. If it is down, purchases fail closed. Its
  signing key is the root of merchant trust and needs HSM-grade
  custody in production; here it is a local Identity.
- Chain-mode disclosure: the merchant/authorizer sees mandate
  specs (workspace path, grants). The attested minimal-claims mode
  from provider.py is the privacy path and is not yet wired for
  spend claims.
- Category/merchant truth is asserted by the merchant id and the
  agent's declared category. A merchant miscategorizing goods
  (books cap, electronics shipped) is a merchant-integrity /
  catalog-attestation problem this layer does not solve.
- Amounts are single-currency per mandate; no FX. Refunds are
  modeled as void-before-capture only; post-capture refunds need
  a credit path that does not exist yet.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets as _secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import ed25519
from .delegation import (DelegatedMandate, Identity, RevocationRegistry,
                         _canonical, chain_hash, verify_chain)
from .kernel import compile_mandate
from .provider import PRESENTATION_HEADER, decode_presentation, \
    encode_presentation

MIN_FEE_BPS = 10
MAX_FEE_BPS = 50
DEFAULT_FEE_BPS = 25


class CommerceError(Exception):
    """A purchase presentation that cannot be constructed."""


def fee_minor(amount_minor: int, fee_bps: int) -> int:
    """Merchant-paid take rate, rounded up to whole minor units.

    The minimum fee is 1 minor unit, which over-charges micro
    purchases (a $1.00 purchase at 25 bps pays 1 cent = 100 bps).
    That distortion is a pricing decision to revisit with real
    volume, not a protocol property."""
    return max(1, -(-amount_minor * fee_bps // 10000))


def _intent(merchant_id, category, amount_minor, currency,
            idempotency_key, description):
    return {"merchant_id": merchant_id, "category": category,
            "amount_minor": amount_minor, "currency": currency,
            "idempotency_key": idempotency_key,
            "description": description}


def _intent_hash(intent: dict) -> str:
    return hashlib.sha256(_canonical(intent)).hexdigest()


def _scope_problem(spend, intent: dict, now: float) -> str | None:
    """None if this spend grant covers the intent."""
    if spend is None:
        return "mandate has no spending authority"
    if intent["currency"] != spend.currency:
        return (f"currency {intent['currency']} != mandate "
                f"currency {spend.currency}")
    if intent["merchant_id"] not in spend.merchants:
        return f"merchant {intent['merchant_id']} not in mandate"
    if intent["category"] not in spend.categories:
        return f"category {intent['category']} not in mandate"
    if intent["amount_minor"] > spend.per_transaction_minor:
        return (f"amount {intent['amount_minor']} exceeds "
                f"per-transaction cap {spend.per_transaction_minor}")
    if spend.expires_at is not None and now > spend.expires_at:
        return "spending authority expired"
    return None


# ---------------------------------------------------------------- agent side

def make_approval(approver: Identity, *, mandate_id: str,
                  merchant_id: str, category: str,
                  amount_minor: int, currency: str,
                  idempotency_key: str, ttl_seconds: float = 300.0,
                  now: float | None = None) -> dict:
    """Owner countersignature for one above-threshold purchase.

    Bound to mandate, merchant, category, amount, and idempotency
    key; single-use (the authorizer consumes its nonce). The
    approver must be the chain's root issuer -- a parent *agent*
    approving its child's purchase is not owner approval."""
    now = time.time() if now is None else now
    body = {"v": 1, "approver": approver.public_key_hex,
            "mandate_id": mandate_id, "merchant_id": merchant_id,
            "category": category, "amount_minor": amount_minor,
            "currency": currency,
            "idempotency_key": idempotency_key,
            "nonce": _secrets.token_hex(16),
            "issued_at": round(now, 3),
            "expires_at": round(now + ttl_seconds, 3)}
    approval = dict(body)
    approval["signature"] = approver.sign(_canonical(body)).hex()
    return approval


def make_purchase_presentation(
        delegated: DelegatedMandate, *, subject: Identity,
        merchant_id: str, category: str, amount_minor: int,
        currency: str, idempotency_key: str, description: str = "",
        approval: dict | None = None, ttl_seconds: float = 60.0,
        now: float | None = None) -> dict:
    """Build a signed purchase presentation for one transaction.

    Out-of-mandate purchases cannot even be presented (same posture
    as provider presentations): the leaf spend grant is checked
    locally before signing."""
    if subject.public_key_hex != delegated.subject_pk:
        raise CommerceError("presenter is not the leaf mandate holder")
    if isinstance(amount_minor, bool) \
            or not isinstance(amount_minor, int) or amount_minor <= 0:
        raise CommerceError("amount_minor must be a positive integer")
    if not idempotency_key:
        raise CommerceError("idempotency_key is required")
    now = time.time() if now is None else now
    caps = compile_mandate(delegated.spec, now=now,
                           require_workspace=False)
    intent = _intent(merchant_id, category, amount_minor, currency,
                     idempotency_key, description)
    problem = _scope_problem(caps.spend, intent, now)
    if problem:
        raise CommerceError(f"cannot present outside mandate: {problem}")
    if amount_minor > caps.spend.approval_threshold_minor \
            and approval is None:
        raise CommerceError(
            "amount exceeds the autonomous approval threshold; "
            "owner approval required")
    body = {"v": 1, "kind": "purchase", "intent": intent,
            "claims": {"mandate_id": delegated.mandate_id,
                       "subject": delegated.subject_pk,
                       "root_issuer": delegated.chain[0]["issuer"],
                       "chain_hash": delegated.chain_hash},
            "chain": delegated.chain,
            "approval": approval,
            "nonce": _secrets.token_hex(16),
            "issued_at": round(now, 3),
            "expires_at": round(now + ttl_seconds, 3)}
    token = dict(body)
    token["signature"] = subject.sign(_canonical(body)).hex()
    return token


# ---------------------------------------------------------------- authorizer

class CommerceAuthorizer:
    """The shared-ledger authorization service (hosted in production).

    One authorizer for all merchants is the point: reservations draw
    every ancestor mandate's cap atomically, so neither sibling
    sub-agents nor multi-merchant shopping can overspend a parent.
    ``identity`` signs authorizations/settlements; merchants pin
    its public key. ``fee_bps`` must be within the 10-50 hypothesis
    band. Reputation callable/floor follow provider.py semantics.
    """

    def __init__(self, *, identity: Identity, trusted_roots=(),
                 registry: RevocationRegistry | None = None,
                 reputation=None, min_reputation: float = 0.0,
                 allow_unknown_reputation: bool = True,
                 fee_bps: int = DEFAULT_FEE_BPS,
                 auth_ttl_seconds: float = 300.0):
        if not MIN_FEE_BPS <= fee_bps <= MAX_FEE_BPS:
            raise CommerceError(
                f"fee_bps {fee_bps} outside the "
                f"{MIN_FEE_BPS}-{MAX_FEE_BPS} band")
        self.identity = identity
        self.trusted_roots = {r.hex() if isinstance(r, bytes) else r
                              for r in trusted_roots}
        self.registry = registry or RevocationRegistry()
        self.reputation = reputation
        self.min_reputation = min_reputation
        self.allow_unknown_reputation = allow_unknown_reputation
        self.fee_bps = fee_bps
        self.auth_ttl_seconds = auth_ttl_seconds
        self._lock = threading.Lock()
        self._spent: dict[tuple, int] = {}     # ledger key -> minor
        self._auths: dict[str, dict] = {}      # auth_id -> record
        self._nonces: dict[str, float] = {}    # presentation nonce
        self._approval_nonces: set[str] = set()
        self._idempotency: dict[tuple, str] = {}
        self._chain_cache: dict[str, list] = {}
        self._fees: dict[str, int] = {}        # currency -> minor
        self._volume: dict[str, int] = {}      # captured volume
        self.authorizations = 0

    # -- introspection ------------------------------------------------
    def spent_minor(self, mandate_id: str) -> int:
        with self._lock:
            return self._spent.get(("total", mandate_id), 0)

    def fees_minor(self, currency: str) -> int:
        with self._lock:
            return self._fees.get(currency, 0)

    def captured_volume_minor(self, currency: str) -> int:
        with self._lock:
            return self._volume.get(currency, 0)

    # -- authorize ------------------------------------------------------
    def authorize(self, token: dict, *,
                  now: float | None = None) -> dict:
        started = time.perf_counter()
        now = time.time() if now is None else now
        decision = self._authorize(token, now)
        decision["latency_ms"] = round(
            (time.perf_counter() - started) * 1000, 3)
        return decision

    def _deny(self, reasons, **kw) -> dict:
        return {"allowed": False, "reasons": reasons,
                "authorization": None, "idempotent_replay": False,
                **kw}

    def _authorize(self, token, now):
        if not isinstance(token, dict) or token.get("v") != 1 \
                or isinstance(token.get("v"), bool) \
                or token.get("kind") != "purchase":
            return self._deny(["malformed purchase presentation"])
        intent = token.get("intent") or {}
        claims = token.get("claims") or {}
        if not isinstance(intent, dict) \
                or not isinstance(claims, dict):
            return self._deny(["malformed purchase presentation"])
        # Type confusion denies, never crashes (list merchant /
        # idempotency key / nonce) and never compares False
        # against every bound (NaN times) -- red-team round 2.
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
        for field in ("merchant_id", "category", "currency",
                      "idempotency_key"):
            if not isinstance(intent.get(field), str) \
                    or not intent[field]:
                return self._deny([f"intent {field} missing/invalid"])
        for field in ("mandate_id", "subject", "root_issuer"):
            if not isinstance(claims.get(field), str) \
                    or not claims[field]:
                return self._deny([f"claims {field} missing/invalid"])
        amount = intent.get("amount_minor")
        base = {"mandate_id": claims.get("mandate_id"),
                "merchant_id": intent.get("merchant_id"),
                "amount_minor": amount,
                "currency": intent.get("currency")}
        if isinstance(amount, bool) or not isinstance(amount, int) \
                or amount <= 0:
            return self._deny(["invalid amount_minor"], **base)
        if not intent.get("idempotency_key"):
            return self._deny(["idempotency_key required"], **base)
        if now > float(token.get("expires_at", 0)):
            return self._deny(["presentation expired"], **base)
        if float(token.get("issued_at", 0)) > now + 30:
            return self._deny(["presentation issued in the future"],
                              **base)

        chain = token.get("chain")
        if not isinstance(chain, list) or not chain:
            return self._deny(["presentation without a chain"], **base)
        if chain_hash(chain) != claims.get("chain_hash"):
            return self._deny(["claims chain_hash mismatch"], **base)
        leaf = chain[-1]
        if leaf.get("mandate_id") != claims.get("mandate_id") \
                or leaf.get("subject") != claims.get("subject") \
                or chain[0].get("issuer") != claims.get("root_issuer"):
            return self._deny(["claims do not match chain"], **base)
        if claims["root_issuer"] not in self.trusted_roots:
            return self._deny(["root issuer is not trusted"], **base)

        signed = {k: v for k, v in token.items() if k != "signature"}
        try:
            sig_ok = ed25519.verify(
                bytes.fromhex(claims["subject"]), _canonical(signed),
                bytes.fromhex(token.get("signature", "")))
        except Exception:
            sig_ok = False
        if not sig_ok:
            return self._deny(["bad presenter signature"], **base)

        problems = self._chain_cache.get(claims["chain_hash"])
        if problems is None:
            problems = verify_chain(chain, claims["root_issuer"],
                                    now=leaf["issued_at"])
            with self._lock:
                self._chain_cache[claims["chain_hash"]] = problems
        if problems:
            return self._deny(
                ["chain verification failed: " + "; ".join(problems)],
                **base)

        # Scope at every link: attenuation already proves child <=
        # parent, but the intent must fit each ancestor's grant
        # (and each ancestor's ledger cap below).
        links = []
        for link in chain:
            try:
                caps = compile_mandate(link["spec"], now=now,
                                       require_workspace=False)
            except Exception as e:
                return self._deny(
                    [f"mandate {link['mandate_id'][:8]} does not "
                     f"compile / expired: {e}"], **base)
            problem = _scope_problem(caps.spend, intent, now)
            if problem:
                return self._deny(
                    [f"outside mandate "
                     f"{link['mandate_id'][:8]}: {problem}"], **base)
            links.append((link["mandate_id"], caps.spend))

        record = self.registry.revocation_for(chain)
        if record is not None:
            return self._deny(
                [f"mandate revoked: {record.get('reason')}"], **base)

        leaf_spend = links[-1][1]
        approval = token.get("approval")
        if amount > leaf_spend.approval_threshold_minor:
            problem = self._check_approval(
                approval, claims, intent, now)
            if problem:
                return self._deny([problem], **base)

        reputation_score = None
        if self.reputation is not None:
            reputation_score = self.reputation(
                claims["subject"], claims["root_issuer"])
            if isinstance(reputation_score, dict):
                reputation_score = reputation_score.get("score")
            if reputation_score is None:
                if not self.allow_unknown_reputation:
                    return self._deny(["unknown reputation"],
                                      reputation_score=None, **base)
            elif isinstance(reputation_score, bool) \
                    or not isinstance(reputation_score, (int, float)) \
                    or not math.isfinite(reputation_score):
                return self._deny(
                    ["invalid reputation score"],
                    reputation_score=None, **base)
            elif reputation_score < self.min_reputation:
                return self._deny(
                    [f"reputation {reputation_score:.2f} below floor "
                     f"{self.min_reputation:.2f}"],
                    reputation_score=reputation_score, **base)

        # Atomic section: replay, idempotency, approval consumption,
        # and ledger reservation happen together, so concurrent
        # authorizations cannot overspend any ancestor cap.
        intent_hash = _intent_hash(intent)
        with self._lock:
            self._sweep_expired(now)
            self._nonces = {n: exp for n, exp in self._nonces.items()
                            if exp >= now}  # token valid at t==expires_at, so its nonce must survive that instant
            if token.get("nonce") in self._nonces:
                return self._deny(["replayed presentation"],
                                  reputation_score=reputation_score,
                                  **base)
            idem_key = (claims["mandate_id"],
                        intent["idempotency_key"])
            existing_id = self._idempotency.get(idem_key)
            if existing_id is not None:
                existing = self._auths[existing_id]
                if existing["intent_hash"] != intent_hash:
                    return self._deny(
                        ["idempotency key reused for a different "
                         "purchase"],
                        reputation_score=reputation_score, **base)
                if existing["status"] in ("voided", "expired"):
                    # The idempotency key pins the outcome; a
                    # retry after void/expiry needs a fresh key
                    # (and a fresh approval, which binds the key).
                    return self._deny(
                        ["idempotency key already used for a "
                         f"{existing['status']} authorization; "
                         "retry with a new key"],
                        reputation_score=reputation_score, **base)
                if existing["status"] in ("authorized", "captured"):
                    self._nonces[token["nonce"]] = \
                        float(token["expires_at"])
                    return {"allowed": True, "reasons": [],
                            "authorization": existing["authorization"],
                            "idempotent_replay": True,
                            "auth_id": existing_id,
                            "fee_minor": existing["fee_minor"],
                            "budget_remaining_minor":
                                self._remaining(links[-1]),
                            "reputation_score": reputation_score,
                            **base}
            if approval is not None \
                    and amount > leaf_spend.approval_threshold_minor:
                if approval.get("nonce") in self._approval_nonces:
                    return self._deny(
                        ["approval already used"],
                        reputation_score=reputation_score, **base)

            draws = []
            for mandate_id, spend in links:
                draws.append((("total", mandate_id),
                              spend.total_minor))
                limit = spend.category_limits_minor.get(
                    intent["category"])
                if limit is not None:
                    draws.append((("category", mandate_id,
                                   intent["category"]), limit))
                limit = spend.merchant_limits_minor.get(
                    intent["merchant_id"])
                if limit is not None:
                    draws.append((("merchant", mandate_id,
                                   intent["merchant_id"]), limit))
            for key, cap in draws:
                spent = self._spent.get(key, 0)
                if spent + amount > cap:
                    return self._deny(
                        [f"spend cap exceeded at {key[0]} "
                         f"{key[1][:8]}: {spent}+{amount} > {cap}"],
                        budget_remaining_minor=max(
                            0, links[-1][1].total_minor
                            - self._spent.get(
                                ("total", links[-1][0]), 0)),
                        reputation_score=reputation_score, **base)
            for key, _cap in draws:
                self._spent[key] = self._spent.get(key, 0) + amount

            auth_id = hashlib.sha256(_canonical(
                {"mandate_id": claims["mandate_id"],
                 "idempotency_key": intent["idempotency_key"],
                 "nonce": token["nonce"]})).hexdigest()[:32]
            fee = fee_minor(amount, self.fee_bps)
            auth_body = {
                "v": 1, "auth_id": auth_id,
                "mandate_id": claims["mandate_id"],
                "subject": claims["subject"],
                "root_issuer": claims["root_issuer"],
                "chain_hash": claims["chain_hash"],
                "merchant_id": intent["merchant_id"],
                "category": intent["category"],
                "amount_minor": amount,
                "currency": intent["currency"],
                "fee_bps": self.fee_bps, "fee_minor": fee,
                "idempotency_key": intent["idempotency_key"],
                "intent_hash": intent_hash,
                "issued_at": round(now, 3),
                "expires_at": round(now + self.auth_ttl_seconds, 3),
                "status": "authorized"}
            authorization = dict(auth_body)
            authorization["signature"] = self.identity.sign(
                _canonical(auth_body)).hex()
            self._auths[auth_id] = {
                "status": "authorized", "intent": dict(intent),
                "intent_hash": intent_hash, "draws": draws,
                "amount_minor": amount, "fee_minor": fee,
                "authorization": authorization,
                "settlement": None,
                "expires_at": auth_body["expires_at"]}
            self._nonces[token["nonce"]] = float(token["expires_at"])
            if approval is not None \
                    and amount > leaf_spend.approval_threshold_minor:
                self._approval_nonces.add(approval["nonce"])
            self._idempotency[idem_key] = auth_id
            self.authorizations += 1
            return {"allowed": True, "reasons": [],
                    "authorization": authorization,
                    "idempotent_replay": False, "auth_id": auth_id,
                    "fee_minor": fee,
                    "budget_remaining_minor": self._remaining(
                        links[-1]),
                    "reputation_score": reputation_score, **base}

    def _remaining(self, leaf_link) -> int:
        mandate_id, spend = leaf_link
        return max(0, spend.total_minor
                   - self._spent.get(("total", mandate_id), 0))

    def _check_approval(self, approval, claims, intent, now):
        if not isinstance(approval, dict):
            return ("amount exceeds the autonomous approval "
                    "threshold; owner approval required")
        if approval.get("approver") != claims["root_issuer"]:
            return "approval is not from the root issuer (owner)"
        for field in ("mandate_id", "merchant_id", "category",
                      "amount_minor", "currency", "idempotency_key"):
            expected = claims["mandate_id"] if field == "mandate_id" \
                else intent[field]
            if approval.get(field) != expected:
                return f"approval does not match purchase ({field})"
        approval_expires = approval.get("expires_at")
        if isinstance(approval_expires, bool) \
                or not isinstance(approval_expires, (int, float)) \
                or not math.isfinite(approval_expires):
            return "approval expiry is not a finite number"
        if now > approval_expires:
            return "approval expired"
        if not isinstance(approval.get("nonce"), str) \
                or not approval["nonce"]:
            return "approval nonce missing/invalid"
        body = {k: approval.get(k) for k in
                ("v", "approver", "mandate_id", "merchant_id",
                 "category", "amount_minor", "currency",
                 "idempotency_key", "nonce", "issued_at",
                 "expires_at")}
        try:
            ok = ed25519.verify(
                bytes.fromhex(approval["approver"]),
                _canonical(body),
                bytes.fromhex(approval.get("signature", "")))
        except Exception:
            ok = False
        return None if ok else "bad approval signature"

    def _sweep_expired(self, now):
        for record in self._auths.values():
            if record["status"] == "authorized" \
                    and now > record["expires_at"]:
                record["status"] = "expired"
                self._release(record)

    def _release(self, record):
        for key, _cap in record["draws"]:
            self._spent[key] = max(
                0, self._spent.get(key, 0) - record["amount_minor"])

    # -- capture / void ---------------------------------------------------
    def capture(self, auth_id: str, *, merchant_id: str,
                merchant_receipt: dict | None = None,
                now: float | None = None) -> dict:
        """TRUST BOUNDARY: caller authentication is the embedding
        service's job. auth_id + merchant_id are known to the
        agent, so an unauthenticated capture/void endpoint would
        let the agent settle or cancel merchant authorizations."""
        now = time.time() if now is None else now
        with self._lock:
            self._sweep_expired(now)
            record = self._auths.get(auth_id)
            if record is None:
                return {"captured": False,
                        "reasons": ["unknown authorization"]}
            if record["intent"]["merchant_id"] != merchant_id:
                return {"captured": False,
                        "reasons": ["merchant mismatch"]}
            if record["status"] == "captured":
                return {"captured": True, "reasons": [],
                        "settlement": record["settlement"],
                        "idempotent_replay": True}
            if record["status"] != "authorized":
                return {"captured": False,
                        "reasons": [f"authorization is "
                                    f"{record['status']}"]}
            intent = record["intent"]
            body = {"v": 1, "auth_id": auth_id,
                    "mandate_id":
                        record["authorization"]["mandate_id"],
                    "merchant_id": merchant_id,
                    "category": intent["category"],
                    "amount_minor": record["amount_minor"],
                    "currency": intent["currency"],
                    "fee_bps": self.fee_bps,
                    "fee_minor": record["fee_minor"],
                    "merchant_net_minor":
                        record["amount_minor"] - record["fee_minor"],
                    "merchant_receipt_hash": hashlib.sha256(
                        _canonical(merchant_receipt)).hexdigest()
                    if merchant_receipt else None,
                    "captured_at": round(now, 3),
                    "status": "captured"}
            settlement = dict(body)
            settlement["signature"] = self.identity.sign(
                _canonical(body)).hex()
            record["status"] = "captured"
            record["settlement"] = settlement
            currency = intent["currency"]
            self._fees[currency] = self._fees.get(currency, 0) \
                + record["fee_minor"]
            self._volume[currency] = self._volume.get(currency, 0) \
                + record["amount_minor"]
            return {"captured": True, "reasons": [],
                    "settlement": settlement,
                    "idempotent_replay": False}

    def void(self, auth_id: str, *, merchant_id: str,
             reason: str = "voided by merchant",
             now: float | None = None) -> dict:
        now = time.time() if now is None else now
        with self._lock:
            self._sweep_expired(now)
            record = self._auths.get(auth_id)
            if record is None:
                return {"voided": False,
                        "reasons": ["unknown authorization"]}
            if record["intent"]["merchant_id"] != merchant_id:
                return {"voided": False, "reasons": ["merchant mismatch"]}
            if record["status"] == "captured":
                return {"voided": False,
                        "reasons": ["already captured; post-capture "
                                    "refund is not modeled"]}
            if record["status"] != "authorized":
                return {"voided": False,
                        "reasons": [f"authorization is "
                                    f"{record['status']}"]}
            record["status"] = "voided"
            self._release(record)
            return {"voided": True, "reasons": [], "reason": reason}


# ---------------------------------------------------------------- merchant side

def verify_authorization(authorization: dict, *, authorizer_pk: str,
                         merchant_id: str, amount_minor: int,
                         currency: str,
                         now: float | None = None) -> list[str]:
    """What a merchant checks before executing an order. [] = ok."""
    now = time.time() if now is None else now
    if not isinstance(authorization, dict):
        return ["malformed authorization"]
    problems = []
    body = {k: v for k, v in authorization.items()
            if k != "signature"}
    try:
        ok = ed25519.verify(bytes.fromhex(authorizer_pk),
                            _canonical(body),
                            bytes.fromhex(
                                authorization.get("signature", "")))
    except Exception:
        ok = False
    if not ok:
        problems.append("bad authorizer signature")
    if authorization.get("merchant_id") != merchant_id:
        problems.append("authorization is for another merchant")
    if authorization.get("amount_minor") != amount_minor:
        problems.append("authorization amount mismatch")
    if authorization.get("currency") != currency:
        problems.append("authorization currency mismatch")
    if authorization.get("status") != "authorized":
        problems.append("authorization not in authorized state")
    expires = authorization.get("expires_at")
    if isinstance(expires, bool) \
            or not isinstance(expires, (int, float)) \
            or not math.isfinite(expires):
        problems.append("authorization expiry is not finite")
    elif now > expires:
        problems.append("authorization expired")
    if isinstance(authorization.get("amount_minor"), bool):
        problems.append("authorization amount mismatch")
    return problems


def verify_evidence_bundle(bundle: dict, *, trusted_root_pk: str,
                           authorizer_pk: str,
                           merchant_pk: str | None = None) -> list[str]:
    """Third-party dispute check over the full evidence bundle.

    Needs only public keys. Verifies the delegation chain and
    attenuation, presenter + approval signatures, that the intent
    fit the leaf spend grant, and that authorization/settlement/
    merchant receipt all describe the same purchase at the stated
    fee. It does not prove goods were delivered -- that is what
    the merchant receipt asserts and a human/process adjudicates.
    """
    problems: list[str] = []
    chain = bundle.get("chain") or []
    presentation = bundle.get("presentation") or {}
    authorization = bundle.get("authorization") or {}
    settlement = bundle.get("settlement") or {}
    intent = presentation.get("intent") or {}
    claims = presentation.get("claims") or {}

    problems += verify_chain(chain, trusted_root_pk,
                             now=presentation.get("issued_at"))
    if not chain:
        return problems + ["empty chain"]
    leaf = chain[-1]
    if claims.get("mandate_id") != leaf.get("mandate_id") \
            or claims.get("subject") != leaf.get("subject"):
        problems.append("presentation claims do not match leaf")
    if chain_hash(chain) != claims.get("chain_hash"):
        problems.append("chain_hash mismatch")
    signed = {k: v for k, v in presentation.items()
              if k != "signature"}
    try:
        ok = ed25519.verify(bytes.fromhex(leaf["subject"]),
                            _canonical(signed),
                            bytes.fromhex(
                                presentation.get("signature", "")))
    except Exception:
        ok = False
    if not ok:
        problems.append("bad presenter signature")

    try:
        caps = compile_mandate(
            leaf["spec"], now=presentation.get("issued_at"),
            require_workspace=False)
        problem = _scope_problem(caps.spend, intent,
                                 presentation.get("issued_at", 0))
        if problem:
            problems.append(f"purchase outside mandate: {problem}")
        elif intent.get("amount_minor", 0) \
                > caps.spend.approval_threshold_minor:
            approval = presentation.get("approval")
            if not isinstance(approval, dict):
                problems.append("above-threshold purchase without "
                                "owner approval")
            elif approval.get("approver") != trusted_root_pk:
                problems.append("approval not from root issuer")
            else:
                body = {k: approval.get(k) for k in
                        ("v", "approver", "mandate_id", "merchant_id",
                         "category", "amount_minor", "currency",
                         "idempotency_key", "nonce", "issued_at",
                         "expires_at")}
                try:
                    ok = ed25519.verify(
                        bytes.fromhex(trusted_root_pk),
                        _canonical(body),
                        bytes.fromhex(approval.get("signature", "")))
                except Exception:
                    ok = False
                if not ok:
                    problems.append("bad approval signature")
                for field in ("merchant_id", "category",
                              "amount_minor", "currency",
                              "idempotency_key"):
                    if approval.get(field) != intent.get(field):
                        problems.append(
                            f"approval {field} mismatch")
                if approval.get("mandate_id") \
                        != claims.get("mandate_id"):
                    problems.append("approval mandate_id mismatch")
                approval_expires = approval.get("expires_at")
                presented_at = presentation.get("issued_at")
                if isinstance(approval_expires, bool) \
                        or not isinstance(approval_expires,
                                          (int, float)) \
                        or not math.isfinite(approval_expires) \
                        or (isinstance(presented_at, (int, float))
                            and approval_expires < presented_at):
                    problems.append(
                        "approval expired before presentation")
    except Exception as e:
        problems.append(f"leaf mandate does not compile: {e}")

    for name, doc in (("authorization", authorization),
                      ("settlement", settlement)):
        if not doc:
            problems.append(f"missing {name}")
            continue
        body = {k: v for k, v in doc.items() if k != "signature"}
        try:
            ok = ed25519.verify(bytes.fromhex(authorizer_pk),
                                _canonical(body),
                                bytes.fromhex(doc.get("signature", "")))
        except Exception:
            ok = False
        if not ok:
            problems.append(f"bad {name} signature")
        for field in ("merchant_id", "category", "amount_minor",
                      "currency"):
            if doc.get(field) != intent.get(field):
                problems.append(f"{name} {field} mismatch")
    if authorization.get("auth_id") != settlement.get("auth_id"):
        problems.append("settlement auth_id mismatch")
    if authorization.get("intent_hash") != _intent_hash(intent):
        problems.append("authorization intent_hash mismatch")
    expected_fee = fee_minor(intent.get("amount_minor", 0),
                             authorization.get("fee_bps", 0)) \
        if authorization.get("fee_bps") else None
    if expected_fee is not None \
            and authorization.get("fee_minor") != expected_fee:
        problems.append("authorization fee does not match bps rate")
    if settlement.get("merchant_net_minor") is not None and \
            settlement["merchant_net_minor"] \
            + settlement.get("fee_minor", 0) \
            != intent.get("amount_minor"):
        problems.append("settlement net + fee != amount")

    receipt = bundle.get("merchant_receipt")
    if receipt is not None:
        if receipt.get("auth_id") != authorization.get("auth_id"):
            problems.append("merchant receipt auth_id mismatch")
        if receipt.get("amount_minor") != intent.get("amount_minor"):
            problems.append("merchant receipt amount mismatch")
        if settlement.get("merchant_receipt_hash") != \
                hashlib.sha256(_canonical(receipt)).hexdigest():
            problems.append("merchant receipt hash mismatch")
        if merchant_pk is not None:
            body = {k: v for k, v in receipt.items()
                    if k != "signature"}
            try:
                ok = ed25519.verify(
                    bytes.fromhex(merchant_pk), _canonical(body),
                    bytes.fromhex(receipt.get("signature", "")))
            except Exception:
                ok = False
            if not ok:
                problems.append("bad merchant receipt signature")
    return problems


class FakeMerchantServer:
    """A merchant that sells only to mandated agents.

    POST /v1/purchase with a presentation header: authorize against
    the shared ledger, verify the authorization as a real merchant
    would, execute the (fake) order, sign a merchant receipt,
    capture, and return the full evidence bundle.
    """

    def __init__(self, authorizer: CommerceAuthorizer, *,
                 merchant_id: str, identity: Identity | None = None,
                 host: str = "127.0.0.1", port: int = 0):
        self.authorizer = authorizer
        self.merchant_id = merchant_id
        self.identity = identity or Identity.generate()
        self.orders: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                if self.path != "/v1/purchase":
                    return self._reply(404, {"error": "not found"})
                encoded = self.headers.get(PRESENTATION_HEADER)
                if not encoded:
                    return self._reply(401, {
                        "error": "purchase presentation required"})
                try:
                    token = decode_presentation(encoded)
                except Exception as e:
                    return self._reply(400, {"error": str(e)})
                if (token.get("intent") or {}).get("merchant_id") \
                        != outer.merchant_id:
                    # Never reserve against another merchant's sale.
                    return self._reply(403, {
                        "error": "presentation is for another "
                                 "merchant"})
                decision = outer.authorizer.authorize(token)
                if not decision["allowed"]:
                    return self._reply(403, {
                        "error": "purchase authorization failed",
                        "decision": decision})
                authorization = decision["authorization"]
                intent = token["intent"]
                problems = verify_authorization(
                    authorization,
                    authorizer_pk=outer.authorizer.identity
                    .public_key_hex,
                    merchant_id=outer.merchant_id,
                    amount_minor=intent["amount_minor"],
                    currency=intent["currency"])
                if problems:
                    return self._reply(502, {
                        "error": "authorizer returned an invalid "
                                 "authorization",
                        "problems": problems})
                order_id = "ord-" + _secrets.token_hex(6)
                receipt_body = {
                    "v": 1, "order_id": order_id,
                    "merchant_id": outer.merchant_id,
                    "auth_id": authorization["auth_id"],
                    "amount_minor": intent["amount_minor"],
                    "currency": intent["currency"],
                    "category": intent["category"],
                    "description": intent.get("description", ""),
                    "issued_at": round(time.time(), 3)}
                receipt = dict(receipt_body)
                receipt["signature"] = outer.identity.sign(
                    _canonical(receipt_body)).hex()
                capture = outer.authorizer.capture(
                    authorization["auth_id"],
                    merchant_id=outer.merchant_id,
                    merchant_receipt=receipt)
                if not capture["captured"]:
                    return self._reply(502, {
                        "error": "capture failed",
                        "capture": capture})
                outer.orders.append(receipt)
                bundle = {"chain": token["chain"],
                          "presentation": token,
                          "authorization": authorization,
                          "merchant_receipt": receipt,
                          "settlement": capture["settlement"]}
                return self._reply(200, {
                    "ok": True, "order_id": order_id,
                    "decision": decision, "bundle": bundle})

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

    def start(self) -> "FakeMerchantServer":
        self._thread.start()
        return self

    def stop(self):
        self._server.shutdown()
        self._server.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
