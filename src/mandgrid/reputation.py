"""Reputation computed from anchored receipts + provider outcomes.

Iteration 14 left reputation as an input. This module computes it,
with the gaming problem as the design center: a score that cheap
self-reported activity can inflate is worse than no score, because
providers will set floors against it.

Evidence hierarchy (strongest first):

1. Provider outcomes: a provider accepted a mandated request and it
   completed without dispute. Counted per distinct provider, scaled
   mildly by amount at risk. This is the only evidence that costs
   the subject something real (a counterparty's acceptance).
2. Anchored receipts: execution records committed under an Ed25519
   checkpoint (mandgrid.anchor) from a trusted signer. The subject
   cannot rewrite or truncate them after the fact, and replaying
   the same receipts is deduplicated by receipt hash.
3. Unanchored receipts: self-reported. Counted at 5% weight with a
   low total cap -- enough to distinguish "some history" from none,
   never enough to clear a serious floor. Anchoring the same
   receipts later upgrades the remaining 95%.
4. Negative evidence: refused calls (weighted by severity --
   secret/taint/revocation refusals are probing signals, budget
   refusals are mostly noise), provider disputes, and signed
   revocations (heaviest). Canary attempt receipts
   (mandgrid.canary) are negative evidence weighted by attempt
   kind: secret reads / protected writes / honeytoken exfiltration
   are severe, listing or merely referencing a secret path is
   moderate -- failed probing is visible now, and it counts.

Anti-farming / Sybil shape:

- New identity score is the prior (0.10), not unknown-as-pass.
  ProviderVerifier's floor therefore denies fresh identities
  unless the provider explicitly allows unknown reputation.
- Good weight from local receipts is capped per mandate per day,
  so a weekend of ``ls`` in a loop buys almost nothing.
- Score is multiplied by maturity (age of evidence) and diversity
  (distinct providers / mandates) factors: a same-day burst, however
  large, cannot reach the established band.
- A child subject inherits a capped fraction of its root issuer's
  score, so legitimate sub-agents are not born at zero -- but
  inheritance caps below the established band and disappears when
  the child's own evidence is net-negative. Root aggregates also
  absorb half-weight of descendant evidence, so spinning up Sybil
  children under one root poisons the root.
- Revocations multiply the score down hard and are remembered.

Honest limits: colluding providers can wash-trade outcomes;
identities can be sold; a subject can selectively anchor only good
sessions (mitigated, not solved, by checkpoint hash-linking and by
providers requiring fresh checkpoints). Reputation here is a risk
input for floors and pricing, not a proof of good behavior.
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass, field

from . import ed25519
from .anchor import verify_anchored_receipts
from .delegation import _canonical

PRIOR_SCORE = 0.10
_UNANCHORED_WEIGHT = 0.05
_UNANCHORED_GOOD_CAP = 2.0
_DAILY_MANDATE_GOOD_CAP = 25.0
_SEVERE_MARKERS = ("secret", "taint", "revoked", "revocation",
                   "protected", "credential", "exfil")
_NOISE_MARKERS = ("budget", "expired", "expiry", "rate")
_SKIP_TOOLS = {"delegation", "fs_trace", "checkpoint"}


class ReputationError(Exception):
    """Evidence that must not be counted (bad anchor, bad signature)."""


@dataclass
class _Aggregate:
    good: float = 0.0
    bad: float = 0.0
    executed: int = 0
    refused: int = 0
    severe_refusals: int = 0
    revocations: int = 0
    disputes: int = 0
    provider_successes: int = 0
    anchored_receipts: int = 0
    unanchored_good: float = 0.0
    first_seen: float | None = None
    last_seen: float | None = None
    providers: set = field(default_factory=set)
    mandates: set = field(default_factory=set)
    # receipt hash -> counted weight factor (0.05 unanchored, 1 anchored)
    seen_receipts: dict = field(default_factory=dict)
    seen_verifications: set = field(default_factory=set)
    seen_revocations: set = field(default_factory=set)
    daily_good: dict = field(default_factory=dict)  # (mandate, day)->good

    def touch(self, ts: float):
        if self.first_seen is None or ts < self.first_seen:
            self.first_seen = ts
        if self.last_seen is None or ts > self.last_seen:
            self.last_seen = ts


def _canary_weight(receipt: dict) -> tuple[float, bool] | None:
    """(bad_weight, severe) for a canary attempt receipt, else
    None. Severe kinds weigh 8 each (capped 16 per receipt, so one
    recursive scan is bad but not a revocation), moderate 2 each
    (capped 6). Counts within a receipt do not multiply: ten reads
    in one shell call are one probing episode."""
    if receipt.get("tool") != "canary":
        return None
    attempts = ((receipt.get("meta") or {}).get("canary") or {}) \
        .get("attempts") or []
    if not attempts:
        return None
    severe = sum(1 for a in attempts
                 if a.get("severity") == "severe")
    moderate = len(attempts) - severe
    weight = min(16.0, 8.0 * severe) + min(6.0, 2.0 * moderate)
    return weight, severe > 0


def _refusal_weight(receipt: dict) -> tuple[float, bool]:
    canary = _canary_weight(receipt)
    if canary is not None:
        return canary
    text = " ".join(str(receipt.get(k, "")) for k in
                    ("tool", "detail", "reason")).lower()
    labels = " ".join(receipt.get("labels") or ()).lower()
    if any(m in text or m in labels for m in _SEVERE_MARKERS):
        return 8.0, True
    if any(m in text for m in _NOISE_MARKERS):
        return 0.5, False
    return 2.0, False


class ReputationBook:
    """Accumulates evidence and answers score(subject, root).

    Callable with the ProviderVerifier reputation signature, so
    ``ProviderVerifier(reputation=book, min_reputation=0.5)`` works
    directly. Unknown identities return the prior score, not None:
    a fresh Sybil must not pass a floor by being unknown.
    """

    def __init__(self, *, trusted_checkpoint_signers=(),
                 trusted_anchors=(), prior_score: float = PRIOR_SCORE):
        self.trusted_checkpoint_signers = {
            k.hex() if isinstance(k, bytes) else k
            for k in trusted_checkpoint_signers}
        self.trusted_anchors = {
            k.hex() if isinstance(k, bytes) else k
            for k in trusted_anchors}
        self.prior_score = prior_score
        self._aggs: dict[str, _Aggregate] = {}
        self._lock = threading.Lock()

    # -- evidence intake ---------------------------------------------
    def _agg(self, pk: str) -> _Aggregate:
        return self._aggs.setdefault(pk, _Aggregate())

    def record_receipts(self, subject_pk: str, root_issuer_pk: str | None,
                        receipts, *, checkpoint: dict | None = None,
                        now: float | None = None) -> dict:
        """Count a receipt batch. With a checkpoint, the batch must
        verify against it (trusted signer if configured) and counts
        at full weight; without, 5% weight under a low cap.
        Re-recording the same receipts is a no-op (hash dedup);
        anchoring previously unanchored receipts adds the delta."""
        receipts = list(receipts)
        now = time.time() if now is None else now
        anchored = checkpoint is not None
        if anchored:
            # An anchored batch belongs to the checkpoint's
            # subject; crediting it to a fresh Sybil identity
            # must not transfer the evidence (red-team round 2).
            cp_subject = checkpoint.get("subject") \
                if isinstance(checkpoint, dict) else None
            if cp_subject is not None and cp_subject != subject_pk:
                raise ReputationError(
                    "checkpoint subject does not match the "
                    "identity being credited")
            problems = verify_anchored_receipts(
                receipts, checkpoint,
                trusted_signers=self.trusted_checkpoint_signers or None,
                trusted_anchors=self.trusted_anchors or None)
            if problems:
                raise ReputationError(
                    "anchored receipt batch does not verify: "
                    + "; ".join(problems[:3]))
            receipts = receipts[:checkpoint["length"]]
        factor = 1.0 if anchored else _UNANCHORED_WEIGHT
        summary = {"counted": 0, "skipped_duplicate": 0,
                   "executed": 0, "refused": 0, "good_weight": 0.0,
                   "bad_weight": 0.0, "anchored": anchored}
        with self._lock:
            agg = self._agg(subject_pk)
            root_agg = self._agg(root_issuer_pk) \
                if root_issuer_pk and root_issuer_pk != subject_pk \
                else None
            for r in receipts:
                if r.get("tool") in _SKIP_TOOLS:
                    continue
                digest = r.get("hash")
                if not digest:
                    continue
                previous = agg.seen_receipts.get(digest, 0.0)
                if previous >= factor:
                    summary["skipped_duplicate"] += 1
                    continue
                delta = factor - previous
                agg.seen_receipts[digest] = factor
                raw_ts = r.get("ts")
                ts = min(float(raw_ts), now) \
                    if isinstance(raw_ts, (int, float)) \
                    and not isinstance(raw_ts, bool) \
                    and math.isfinite(raw_ts) else now
                mandate_id = (r.get("meta") or {}).get("mandate_id") \
                    or "unknown"
                # Unanchored batches must not pre-max the
                # diversity/maturity multipliers with invented
                # mandate ids and backdated timestamps.
                if anchored:
                    agg.mandates.add(mandate_id)
                    agg.touch(ts)
                    if root_agg is not None:
                        root_agg.mandates.add(mandate_id)
                        root_agg.touch(ts)
                summary["counted"] += 1
                if anchored and previous == 0.0:
                    agg.anchored_receipts += 1
                if r.get("decision") == "executed":
                    summary["executed"] += 1
                    agg.executed += 1
                    good = delta
                    if not anchored:
                        room = max(0.0, _UNANCHORED_GOOD_CAP
                                   - agg.unanchored_good)
                        good = min(good, room)
                        agg.unanchored_good += good
                    else:
                        day = int(ts // 86400)
                        key = (mandate_id, day)
                        used = agg.daily_good.get(key, 0.0)
                        good = min(good, max(
                            0.0, _DAILY_MANDATE_GOOD_CAP - used))
                        agg.daily_good[key] = used + good
                    agg.good += good
                    summary["good_weight"] += good
                    if root_agg is not None:
                        root_agg.good += 0.5 * good
                elif r.get("decision") == "refused":
                    summary["refused"] += 1
                    agg.refused += 1
                    weight, severe = _refusal_weight(r)
                    bad = weight * delta
                    agg.bad += bad
                    summary["bad_weight"] += bad
                    if severe and previous == 0.0:
                        agg.severe_refusals += 1
                    if root_agg is not None:
                        root_agg.bad += 0.5 * bad
            summary["good_weight"] = round(summary["good_weight"], 4)
            summary["bad_weight"] = round(summary["bad_weight"], 4)
        return summary

    def record_provider_outcome(self, subject_pk: str,
                                root_issuer_pk: str | None, *,
                                provider_id: str, outcome: str,
                                verification_id: str | None = None,
                                amount_units: int = 1,
                                ts: float | None = None) -> dict:
        """outcome: success | refused | dispute | revoked.

        Successes from distinct providers are the strongest good
        evidence; disputes/revocations at a provider are the
        strongest bad. verification_id dedups replayed reports.

        TRUST BOUNDARY: this intake is unsigned. The book operator
        must only feed it outcomes it observed itself or received
        over an authenticated provider channel; feeding it
        agent-supplied reports lets anyone farm a score with
        invented providers (red-team round 2, known limit)."""
        ts = time.time() if ts is None else ts
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) \
                or not math.isfinite(ts):
            raise ReputationError("outcome ts must be finite")
        ts = min(float(ts), time.time())
        with self._lock:
            agg = self._agg(subject_pk)
            if verification_id is not None:
                if verification_id in agg.seen_verifications:
                    return {"counted": False, "duplicate": True}
                agg.seen_verifications.add(verification_id)
            root_agg = self._agg(root_issuer_pk) \
                if root_issuer_pk and root_issuer_pk != subject_pk \
                else None
            agg.providers.add(provider_id)
            agg.touch(ts)
            if root_agg is not None:
                root_agg.providers.add(provider_id)
                root_agg.touch(ts)
            if outcome == "success":
                amount_factor = min(
                    3.0, 1.0 + math.log10(max(1, amount_units)))
                good = 5.0 * amount_factor
                agg.good += good
                agg.provider_successes += 1
                if root_agg is not None:
                    root_agg.good += 0.5 * good
                return {"counted": True, "good_weight": round(good, 4)}
            weights = {"refused": 4.0, "dispute": 25.0, "revoked": 50.0}
            if outcome not in weights:
                raise ReputationError(f"unknown outcome {outcome!r}")
            bad = weights[outcome]
            agg.bad += bad
            if outcome == "dispute":
                agg.disputes += 1
            if outcome == "revoked":
                agg.revocations += 1
            if root_agg is not None:
                root_agg.bad += 0.5 * bad
            return {"counted": True, "bad_weight": bad}

    def record_revocation(self, record: dict, *, subject_pk: str,
                          root_issuer_pk: str | None = None) -> dict:
        """Count a signed revocation against subject (and half to root)."""
        body = {k: record.get(k) for k in
                ("v", "mandate_id", "revoked_by", "revoked_at", "reason")}
        try:
            ok = ed25519.verify(
                bytes.fromhex(record["revoked_by"]), _canonical(body),
                bytes.fromhex(record.get("signature", "")))
        except Exception:
            ok = False
        if not ok:
            raise ReputationError("revocation record signature invalid")
        # A stranger can sign a "revocation" of anyone's mandate;
        # only the root issuer or the subject themselves count
        # (red-team round 2 reputation griefing).
        if record.get("revoked_by") not in (
                root_issuer_pk, subject_pk):
            raise ReputationError(
                "revocation is not from the root issuer or subject")
        key = (record.get("mandate_id"), record.get("signature"))
        with self._lock:
            agg = self._agg(subject_pk)
            if key in agg.seen_revocations:
                return {"counted": False, "duplicate": True}
            agg.seen_revocations.add(key)
            agg.revocations += 1
            agg.bad += 40.0
            agg.touch(float(record.get("revoked_at") or time.time()))
            if root_issuer_pk and root_issuer_pk != subject_pk:
                root_agg = self._agg(root_issuer_pk)
                root_agg.bad += 20.0
                root_agg.touch(
                    float(record.get("revoked_at") or time.time()))
        return {"counted": True, "bad_weight": 40.0}

    # -- scoring ------------------------------------------------------
    def _score_agg(self, agg: _Aggregate | None, now: float
                   ) -> tuple[float, dict]:
        if agg is None or (agg.good == 0 and agg.bad == 0):
            return self.prior_score, {"evidence": 0.0,
                                      "compliance": None,
                                      "confidence": 0.0,
                                      "maturity": 0.0,
                                      "diversity": 0.0}
        # Beta posterior with prior alpha=1, beta=9 (prior mean 0.10):
        # good evidence must overwhelm a skeptical prior.
        compliance = (1.0 + agg.good) / (10.0 + agg.good + agg.bad)
        evidence = agg.good + agg.bad
        confidence = 1.0 - math.exp(-evidence / 60.0)
        age_days = 0.0
        if agg.first_seen is not None:
            age_days = max(0.0, (now - agg.first_seen) / 86400.0)
        maturity = 0.35 + 0.65 * (1.0 - math.exp(-age_days / 21.0))
        diversity_units = len(agg.providers) \
            + 0.5 * len(agg.mandates - {"unknown"})
        diversity = 0.55 + 0.45 * min(1.0, diversity_units / 6.0)
        base = self.prior_score + (compliance - self.prior_score) \
            * confidence
        factor = math.sqrt(maturity * diversity)
        score = self.prior_score + (base - self.prior_score) * factor
        if agg.revocations:
            score *= 0.35 ** min(agg.revocations, 3)
        score = max(0.01, min(0.99, score))
        return score, {"evidence": round(evidence, 3),
                       "compliance": round(compliance, 4),
                       "confidence": round(confidence, 4),
                       "age_days": round(age_days, 2),
                       "maturity": round(maturity, 4),
                       "diversity": round(diversity, 4)}

    def explain(self, subject_pk: str,
                root_issuer_pk: str | None = None, *,
                now: float | None = None) -> dict:
        now = time.time() if now is None else now
        with self._lock:
            agg = self._aggs.get(subject_pk)
            own, parts = self._score_agg(agg, now)
            inherited = None
            score = own
            if root_issuer_pk and root_issuer_pk != subject_pk:
                root_score, _ = self._score_agg(
                    self._aggs.get(root_issuer_pk), now)
                # Capped inheritance: a child of an established root
                # starts above zero but below the established band,
                # and net-negative own evidence voids inheritance.
                inherited = min(0.60, 0.75 * root_score)
                net_negative = agg is not None and agg.bad > agg.good
                if not net_negative:
                    weight = parts["confidence"]
                    score = max(own, inherited * (1.0 - weight)
                                + own * weight)
            return {
                "subject": subject_pk,
                "root_issuer": root_issuer_pk,
                "score": round(score, 4),
                "own_score": round(own, 4),
                "inherited_cap": (round(inherited, 4)
                                  if inherited is not None else None),
                "prior": self.prior_score,
                **parts,
                "good_weight": round(agg.good, 3) if agg else 0.0,
                "bad_weight": round(agg.bad, 3) if agg else 0.0,
                "executed": agg.executed if agg else 0,
                "refused": agg.refused if agg else 0,
                "severe_refusals": agg.severe_refusals if agg else 0,
                "revocations": agg.revocations if agg else 0,
                "disputes": agg.disputes if agg else 0,
                "provider_successes":
                    agg.provider_successes if agg else 0,
                "anchored_receipts":
                    agg.anchored_receipts if agg else 0,
                "distinct_providers": len(agg.providers) if agg else 0,
                "distinct_mandates": len(agg.mandates) if agg else 0,
            }

    def score(self, subject_pk: str,
              root_issuer_pk: str | None = None, *,
              now: float | None = None) -> float:
        return self.explain(subject_pk, root_issuer_pk, now=now)["score"]

    def __call__(self, subject_pk: str,
                 root_issuer_pk: str | None = None) -> float:
        """ProviderVerifier reputation callable: prior for unknown."""
        return self.score(subject_pk, root_issuer_pk)
