"""External anchoring for receipt chains.

Receipts themselves are HMAC-signed with a host-local key: fast and
tamper-evident for the host, but a third party cannot verify them.
This module adds the asymmetric layer:

- A *checkpoint* is an Ed25519-signed commitment to
  ``(length, head_hash)`` of a receipt chain, bound to the mandate /
  delegation chain / subject it belongs to and hash-linked to the
  previous checkpoint. Anyone with the signer's public key can
  verify it, and anyone holding the receipts can recompute the hash
  chain (receipt bodies hash with plain SHA-256; the HMAC is not
  needed for that) and check that the first ``length`` receipts are
  exactly the ones the checkpoint commits to. Tampering with any
  receipt body, reordering, or truncating below the checkpoint
  length breaks verification. Receipts after the checkpoint are
  simply not covered yet.
- An *anchor log* is an append-only, hash-chained log of checkpoints
  countersigned by an anchor identity (in production: the hosted
  Mandgrid verifier / transparency service). Inclusion in the log
  proves the checkpoint existed by the anchor's timestamp and makes
  silent rollback detectable to anyone who has seen a later log
  head. It does not by itself prevent a malicious anchor from
  forking the log for different viewers; that needs head gossip /
  public witnessing, which is a deployment property, not something
  this local module can conjure.

Trust model, honestly: a checkpoint proves the *signer* committed to
this execution record. If the signer key is held by the agent
itself, a compromised agent can fabricate a whole chain and sign it.
The signer should be the host-side executor / hosted verifier --
the same side that holds mandate issuer keys -- and providers
should pin trusted checkpoint signers (ProviderVerifier does).
What anchoring buys even then: the record cannot be quietly edited
or truncated *after* the checkpoint, provider decisions can be tied
to an exact execution history, and reputation can be computed from
records the subject cannot rewrite retroactively.
"""

from __future__ import annotations

import hashlib
import json
import math
import threading
import time
from pathlib import Path

from . import ed25519
from .delegation import Identity, _canonical

CHECKPOINT_SCHEMA = "mandgrid-receipt-checkpoint/1"
ANCHOR_LOG_SCHEMA = "mandgrid-anchor-log/1"
_ZERO_HASH = "0" * 64
_RECEIPT_BODY_KEYS = ("seq", "ts", "tool", "detail", "decision",
                      "reason", "labels", "usage", "prev_hash")


class AnchorError(Exception):
    """A checkpoint/anchor operation that must not happen."""


# ---------------------------------------------------------------- receipts

def receipt_body_hash(receipt: dict) -> str:
    """SHA-256 of a receipt body, exactly as ReceiptChain computes it.

    Public on purpose: third parties recompute this without the
    host's HMAC key."""
    body = {k: receipt[k] for k in _RECEIPT_BODY_KEYS}
    if "meta" in receipt:
        body["meta"] = receipt["meta"]
    return hashlib.sha256(_canonical(body)).hexdigest()


def verify_receipt_hash_chain(receipts, *, upto: int | None = None
                              ) -> list[str]:
    """Problems with the hash chain of receipts[:upto] ([] == ok)."""
    problems = []
    prev = _ZERO_HASH
    subset = list(receipts)[:upto] if upto is not None else list(receipts)
    for i, r in enumerate(subset):
        if not isinstance(r, dict):
            return [f"receipt {i} is not an object"]
        if r.get("seq") != i:
            problems.append(f"receipt {i}: seq is {r.get('seq')!r}")
        if r.get("prev_hash") != prev:
            problems.append(f"receipt {i}: prev_hash mismatch")
        try:
            actual = receipt_body_hash(r)
        except (KeyError, TypeError) as e:
            problems.append(f"receipt {i}: malformed body ({e})")
            break
        if actual != r.get("hash"):
            problems.append(f"receipt {i}: body hash mismatch "
                            "(tampered after issuance)")
        prev = r.get("hash") or prev
    return problems


def receipt_head_of(receipts) -> dict:
    receipts = list(receipts)
    return {"length": len(receipts),
            "head_hash": receipts[-1]["hash"] if receipts
            else _ZERO_HASH}


# ---------------------------------------------------------------- checkpoint

def make_checkpoint(receipts=None, *, head: dict | None = None,
                    signer: Identity, subject_pk: str | None = None,
                    mandate_id: str | None = None,
                    chain_hash: str | None = None,
                    root_issuer_pk: str | None = None,
                    prev_checkpoint: dict | None = None,
                    now: float | None = None) -> dict:
    """Sign a checkpoint over a receipt chain (or a bare head).

    Passing ``receipts`` validates the hash chain first: a signer
    must never checkpoint a record that does not verify. Passing
    only ``head`` is for signers that received the head from a
    trusted executor process.
    """
    if receipts is not None:
        receipts = list(receipts)
        problems = verify_receipt_hash_chain(receipts)
        if problems:
            raise AnchorError(
                "refusing to checkpoint an invalid receipt chain: "
                + "; ".join(problems[:3]))
        derived = receipt_head_of(receipts)
        if head is not None and (head.get("length") != derived["length"]
                                 or head.get("head_hash")
                                 != derived["head_hash"]):
            raise AnchorError("head does not match receipts")
        head = derived
    if head is None:
        raise AnchorError("make_checkpoint needs receipts or head")
    length, head_hash = head.get("length"), head.get("head_hash")
    if not isinstance(length, int) or length < 0 \
            or not isinstance(head_hash, str) or len(head_hash) != 64:
        raise AnchorError("malformed receipt head")
    if prev_checkpoint is not None:
        prev_problems = verify_checkpoint(prev_checkpoint)
        if prev_problems:
            raise AnchorError("prev_checkpoint does not verify: "
                              + "; ".join(prev_problems[:3]))
        if length < prev_checkpoint["length"]:
            raise AnchorError(
                "checkpoint length goes backwards "
                f"({length} < {prev_checkpoint['length']}): rollback")
        if length == prev_checkpoint["length"] \
                and head_hash != prev_checkpoint["head_hash"]:
            raise AnchorError(
                "same length, different head than prev checkpoint: fork")
    now = time.time() if now is None else now
    body = {
        "v": 1,
        "schema": CHECKPOINT_SCHEMA,
        "signer": signer.public_key_hex,
        "subject": subject_pk or signer.public_key_hex,
        "mandate_id": mandate_id,
        "chain_hash": chain_hash,
        "root_issuer": root_issuer_pk,
        "length": length,
        "head_hash": head_hash,
        "prev_checkpoint_hash": (prev_checkpoint["checkpoint_hash"]
                                 if prev_checkpoint else None),
        "checkpoint_seq": (prev_checkpoint["checkpoint_seq"] + 1
                           if prev_checkpoint else 0),
        "issued_at": round(now, 3),
    }
    checkpoint = dict(body)
    checkpoint["checkpoint_hash"] = hashlib.sha256(
        _canonical(body)).hexdigest()
    checkpoint["signature"] = signer.sign(_canonical(body)).hex()
    return checkpoint


def countersign_checkpoint(checkpoint: dict, *, anchor: Identity,
                           now: float | None = None) -> dict:
    """Anchor countersignature: this checkpoint existed by now.

    Returns a copy; the original checkpoint is untouched so the
    subject-signed form remains independently verifiable."""
    problems = verify_checkpoint(checkpoint)
    if problems:
        raise AnchorError("refusing to countersign invalid checkpoint: "
                          + "; ".join(problems[:3]))
    now = time.time() if now is None else now
    attestation = {
        "anchor": anchor.public_key_hex,
        "checkpoint_hash": checkpoint["checkpoint_hash"],
        "anchored_at": round(now, 3),
    }
    out = dict(checkpoint)
    out["anchor_attestation"] = {
        **attestation,
        "signature": anchor.sign(_canonical(attestation)).hex(),
    }
    return out


def _pk_set(keys) -> set:
    return {k.hex() if isinstance(k, bytes) else k for k in keys or ()}


def verify_checkpoint(checkpoint, *, trusted_signers=None,
                      trusted_anchors=None,
                      require_anchor: bool = False) -> list[str]:
    """Problems with a checkpoint ([] == ok). Public keys only."""
    if not isinstance(checkpoint, dict):
        return ["checkpoint is not an object"]
    if checkpoint.get("schema") != CHECKPOINT_SCHEMA \
            or checkpoint.get("v") != 1 \
            or isinstance(checkpoint.get("v"), bool):
        return ["unknown checkpoint schema"]
    # Type confusion must be a problem list, never a crash
    # (length="20" -- red-team round 2).
    length = checkpoint.get("length")
    if isinstance(length, bool) or not isinstance(length, int) \
            or length < 0:
        return ["checkpoint length is not a non-negative integer"]
    seq = checkpoint.get("checkpoint_seq")
    if seq is not None and (isinstance(seq, bool)
                            or not isinstance(seq, int) or seq < 0):
        return ["checkpoint_seq is not a non-negative integer"]
    issued = checkpoint.get("issued_at")
    if issued is not None and (isinstance(issued, bool)
                               or not isinstance(issued, (int, float))
                               or not math.isfinite(issued)):
        return ["checkpoint issued_at is not finite"]
    body = {k: checkpoint.get(k) for k in (
        "v", "schema", "signer", "subject", "mandate_id", "chain_hash",
        "root_issuer", "length", "head_hash", "prev_checkpoint_hash",
        "checkpoint_seq", "issued_at")}
    problems = []
    if hashlib.sha256(_canonical(body)).hexdigest() \
            != checkpoint.get("checkpoint_hash"):
        problems.append("checkpoint_hash mismatch (tampered)")
    signers = _pk_set(trusted_signers)
    if signers and checkpoint.get("signer") not in signers:
        problems.append("checkpoint signer is not trusted")
    try:
        ok = ed25519.verify(bytes.fromhex(checkpoint["signer"]),
                            _canonical(body),
                            bytes.fromhex(checkpoint.get("signature", "")))
    except Exception:
        ok = False
    if not ok:
        problems.append("bad checkpoint signature")
    attestation = checkpoint.get("anchor_attestation")
    if require_anchor and not attestation:
        problems.append("anchor countersignature required but absent")
    if attestation:
        anchors = _pk_set(trusted_anchors)
        if anchors and attestation.get("anchor") not in anchors:
            problems.append("anchor is not trusted")
        if attestation.get("checkpoint_hash") \
                != checkpoint.get("checkpoint_hash"):
            problems.append("anchor attestation is for another checkpoint")
        signed = {k: attestation.get(k) for k in
                  ("anchor", "checkpoint_hash", "anchored_at")}
        try:
            ok = ed25519.verify(
                bytes.fromhex(attestation["anchor"]),
                _canonical(signed),
                bytes.fromhex(attestation.get("signature", "")))
        except Exception:
            ok = False
        if not ok:
            problems.append("bad anchor countersignature")
    return problems


def verify_anchored_receipts(receipts, checkpoint, *,
                             trusted_signers=None,
                             trusted_anchors=None,
                             require_anchor: bool = False) -> list[str]:
    """Third-party check: these receipts are the checkpointed record.

    Receipts beyond the checkpoint length are allowed (not covered
    yet); fewer is truncation. No HMAC key needed."""
    problems = verify_checkpoint(
        checkpoint, trusted_signers=trusted_signers,
        trusted_anchors=trusted_anchors, require_anchor=require_anchor)
    if problems:
        return problems
    receipts = list(receipts)
    length = checkpoint["length"]
    if len(receipts) < length:
        return [f"receipt chain truncated: {len(receipts)} receipts "
                f"< checkpoint length {length}"]
    problems = verify_receipt_hash_chain(receipts, upto=length)
    if problems:
        return problems
    head = receipt_head_of(receipts[:length])
    if head["head_hash"] != checkpoint["head_hash"]:
        return ["receipt head does not match checkpoint head_hash"]
    return []


def checkpoint_size_bytes(checkpoint: dict) -> int:
    return len(json.dumps(checkpoint, separators=(",", ":")).encode())


# ---------------------------------------------------------------- policy

class CheckpointPolicy:
    """When to checkpoint: every N receipts or T seconds.

    Defaults (100 receipts / 300s) keep the unanchored tail small
    while Ed25519 signing (~6ms pure-Python) stays negligible:
    at 10 tool calls/s that is one signature per 10s of agent work.
    Providers that need fresher accountability can require a
    checkpoint at presentation time instead of relying on cadence.
    """

    def __init__(self, *, every_n: int = 100,
                 every_seconds: float = 300.0):
        if every_n <= 0 or every_seconds <= 0:
            raise AnchorError("checkpoint policy values must be positive")
        self.every_n = every_n
        self.every_seconds = every_seconds

    def due(self, *, length: int, last_length: int,
            last_at: float | None, now: float | None = None,
            force: bool = False) -> bool:
        if force:
            return True
        if length <= last_length:
            return False
        if length - last_length >= self.every_n:
            return True
        now = time.time() if now is None else now
        return last_at is not None and now - last_at >= self.every_seconds


class ReceiptCheckpointer:
    """Stateful checkpointing for one session's receipt chain."""

    def __init__(self, *, signer: Identity,
                 policy: CheckpointPolicy | None = None,
                 subject_pk: str | None = None,
                 mandate_id: str | None = None,
                 chain_hash: str | None = None,
                 root_issuer_pk: str | None = None,
                 anchor_log: "AnchorLog | None" = None):
        self.signer = signer
        self.policy = policy or CheckpointPolicy()
        self.subject_pk = subject_pk
        self.mandate_id = mandate_id
        self.chain_hash = chain_hash
        self.root_issuer_pk = root_issuer_pk
        self.anchor_log = anchor_log
        self.last_checkpoint: dict | None = None
        self._last_at: float | None = None

    def maybe_checkpoint(self, receipts, *, force: bool = False,
                         now: float | None = None) -> dict | None:
        receipts = list(receipts)
        now = time.time() if now is None else now
        if not self.policy.due(
                length=len(receipts),
                last_length=(self.last_checkpoint["length"]
                             if self.last_checkpoint else 0),
                last_at=self._last_at, now=now, force=force):
            return None
        checkpoint = make_checkpoint(
            receipts, signer=self.signer, subject_pk=self.subject_pk,
            mandate_id=self.mandate_id, chain_hash=self.chain_hash,
            root_issuer_pk=self.root_issuer_pk,
            prev_checkpoint=self.last_checkpoint, now=now)
        if self.anchor_log is not None:
            checkpoint = self.anchor_log.append(checkpoint, now=now)[
                "checkpoint"]
        self.last_checkpoint = checkpoint
        self._last_at = now
        return checkpoint

    def checkpoint(self, receipts, *, now: float | None = None) -> dict:
        return self.maybe_checkpoint(receipts, force=True, now=now)


# ---------------------------------------------------------------- anchor log

class AnchorLog:
    """Append-only hash-chained log of checkpoints, anchor-signed.

    Local form of the hosted transparency service: in-memory and/or
    JSONL file. Each entry binds the checkpoint, the previous entry
    hash, and the anchor's timestamp under the anchor's signature.
    """

    def __init__(self, *, anchor: Identity, path: str | Path | None = None,
                 trusted_signers=None):
        self.anchor = anchor
        self._path = Path(path) if path else None
        self.trusted_signers = _pk_set(trusted_signers)
        self._entries: list[dict] = []
        self._lock = threading.RLock()
        if self._path is not None and self._path.exists():
            for line in self._path.read_text().splitlines():
                if line.strip():
                    self._entries.append(json.loads(line))
            problems = self.verify()
            if problems:
                raise AnchorError("existing anchor log does not verify: "
                                  + "; ".join(problems[:3]))

    def __len__(self) -> int:
        return len(self._entries)

    def entries(self) -> list[dict]:
        with self._lock:
            return list(self._entries)

    def head(self) -> dict:
        """Signed (length, head_hash) commitment to the whole log."""
        with self._lock:
            body = {"schema": ANCHOR_LOG_SCHEMA,
                    "anchor": self.anchor.public_key_hex,
                    "length": len(self._entries),
                    "head_hash": (self._entries[-1]["entry_hash"]
                                  if self._entries else _ZERO_HASH)}
        return {**body,
                "signature": self.anchor.sign(_canonical(body)).hex()}

    def append(self, checkpoint: dict, *,
               now: float | None = None) -> dict:
        problems = verify_checkpoint(
            checkpoint,
            trusted_signers=self.trusted_signers or None)
        if problems:
            raise AnchorError("refusing to anchor invalid checkpoint: "
                              + "; ".join(problems[:3]))
        now = time.time() if now is None else now
        anchored = countersign_checkpoint(
            checkpoint, anchor=self.anchor, now=now)
        with self._lock:
            # Idempotent re-append of the same checkpoint returns the
            # existing entry instead of forking the log with a dup.
            for entry in self._entries:
                if entry["checkpoint_hash"] == checkpoint[
                        "checkpoint_hash"]:
                    return entry
            body = {
                "v": 1,
                "schema": ANCHOR_LOG_SCHEMA,
                "seq": len(self._entries),
                "prev_entry_hash": (self._entries[-1]["entry_hash"]
                                    if self._entries else _ZERO_HASH),
                "checkpoint_hash": checkpoint["checkpoint_hash"],
                "checkpoint": anchored,
                "anchored_at": round(now, 3),
            }
            entry = dict(body)
            entry["entry_hash"] = hashlib.sha256(
                _canonical(body)).hexdigest()
            entry["signature"] = self.anchor.sign(
                _canonical(body)).hex()
            self._entries.append(entry)
            if self._path is not None:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._path.open("a") as f:
                    f.write(json.dumps(entry) + "\n")
            return entry

    def verify(self, *, trusted_anchor_pk: str | None = None
               ) -> list[str]:
        anchor_pk = trusted_anchor_pk or self.anchor.public_key_hex
        problems = []
        prev = _ZERO_HASH
        for i, entry in enumerate(self._entries):
            if entry.get("seq") != i:
                problems.append(f"entry {i}: seq mismatch")
            if entry.get("prev_entry_hash") != prev:
                problems.append(f"entry {i}: prev_entry_hash mismatch")
            body = {k: entry.get(k) for k in (
                "v", "schema", "seq", "prev_entry_hash",
                "checkpoint_hash", "checkpoint", "anchored_at")}
            if hashlib.sha256(_canonical(body)).hexdigest() \
                    != entry.get("entry_hash"):
                problems.append(f"entry {i}: entry_hash mismatch")
            try:
                ok = ed25519.verify(
                    bytes.fromhex(anchor_pk), _canonical(body),
                    bytes.fromhex(entry.get("signature", "")))
            except Exception:
                ok = False
            if not ok:
                problems.append(f"entry {i}: bad anchor signature")
            cp_problems = verify_checkpoint(
                entry.get("checkpoint") or {},
                trusted_anchors=[anchor_pk], require_anchor=True)
            problems += [f"entry {i}: {p}" for p in cp_problems]
            if (entry.get("checkpoint") or {}).get(
                    "checkpoint_hash") != entry.get("checkpoint_hash"):
                problems.append(f"entry {i}: checkpoint_hash mismatch")
            prev = entry.get("entry_hash") or prev
        return problems

    def inclusion_proof(self, checkpoint_hash: str) -> dict | None:
        """Entry + signed log head, verifiable with the anchor pk.

        The head lets a verifier who has seen a later head detect a
        forked/rolled-back log view; a first-time verifier trusts
        the anchor key it pinned."""
        with self._lock:
            for entry in self._entries:
                if entry["checkpoint_hash"] == checkpoint_hash:
                    return {"entry": entry, "log_head": self.head()}
        return None


def verify_inclusion_proof(proof, *, trusted_anchor_pk: str) -> list[str]:
    if not isinstance(proof, dict) or "entry" not in proof:
        return ["malformed inclusion proof"]
    entry, head = proof["entry"], proof.get("log_head") or {}
    problems = []
    body = {k: entry.get(k) for k in (
        "v", "schema", "seq", "prev_entry_hash", "checkpoint_hash",
        "checkpoint", "anchored_at")}
    if hashlib.sha256(_canonical(body)).hexdigest() \
            != entry.get("entry_hash"):
        problems.append("entry_hash mismatch (tampered)")
    try:
        ok = ed25519.verify(bytes.fromhex(trusted_anchor_pk),
                            _canonical(body),
                            bytes.fromhex(entry.get("signature", "")))
    except Exception:
        ok = False
    if not ok:
        problems.append("bad anchor signature on entry")
    problems += verify_checkpoint(
        entry.get("checkpoint") or {},
        trusted_anchors=[trusted_anchor_pk], require_anchor=True)
    head_body = {k: head.get(k) for k in
                 ("schema", "anchor", "length", "head_hash")}
    if head.get("anchor") != trusted_anchor_pk:
        problems.append("log head is from another anchor")
    try:
        ok = ed25519.verify(bytes.fromhex(trusted_anchor_pk),
                            _canonical(head_body),
                            bytes.fromhex(head.get("signature", "")))
    except Exception:
        ok = False
    if not ok:
        problems.append("bad anchor signature on log head")
    if isinstance(head.get("length"), int) \
            and entry.get("seq", 0) >= head["length"]:
        problems.append("entry is beyond the log head length")
    return problems
