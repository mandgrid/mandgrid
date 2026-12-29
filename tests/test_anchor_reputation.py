"""Iteration 15: receipt external anchor + reputation computation.

Checkpoint sign/verify with public keys only, tamper/truncation/
rollback detection, anchor log inclusion, provider token binding,
and reputation scoring with anti-farming / Sybil shape.
"""

import copy
import statistics
import tempfile
import time
import unittest
from pathlib import Path

from mandgrid import Identity, Mandate, RevocationRegistry
from mandgrid.anchor import (AnchorError, AnchorLog, CheckpointPolicy,
                            ReceiptCheckpointer, checkpoint_size_bytes,
                            countersign_checkpoint, make_checkpoint,
                            verify_anchored_receipts, verify_checkpoint,
                            verify_inclusion_proof)
from mandgrid.kernel import ReceiptChain
from mandgrid.provider import ProviderVerifier, make_presentation
from mandgrid.reputation import ReputationBook, ReputationError

HOST = "api.provider.example"
ACTION = {"kind": "http", "method": "POST", "path": "/v1/orders"}
BODY = b'{"item": "book"}'


def make_receipts(n, *, executed=True, mandate_id="m-1",
                  tool="shell", reason="ok"):
    chain = ReceiptChain(b"k" * 32)
    chain.default_meta = {"mandate_id": mandate_id}
    for i in range(n):
        chain.append(tool=tool, detail=f"call {i}",
                     decision="executed" if executed else "refused",
                     reason=reason)
    return chain.receipts


class TestCheckpoint(unittest.TestCase):
    def setUp(self):
        self.signer = Identity.generate()
        self.subject = Identity.generate()
        self.receipts = make_receipts(12)

    def checkpoint(self, receipts=None, **kw):
        kw.setdefault("signer", self.signer)
        kw.setdefault("subject_pk", self.subject.public_key_hex)
        kw.setdefault("mandate_id", "m-1")
        return make_checkpoint(receipts or self.receipts, **kw)

    def test_third_party_verifies_with_public_key_only(self):
        cp = self.checkpoint()
        self.assertEqual(verify_checkpoint(
            cp, trusted_signers=[self.signer.public_key_hex]), [])
        self.assertEqual(verify_anchored_receipts(
            self.receipts, cp,
            trusted_signers=[self.signer.public_key_hex]), [])
        # Untrusted signer is rejected even with a valid signature.
        problems = verify_anchored_receipts(
            self.receipts, cp,
            trusted_signers=[Identity.generate().public_key_hex])
        self.assertTrue(any("not trusted" in p for p in problems))

    def test_tampered_receipt_detected(self):
        cp = self.checkpoint()
        forged = copy.deepcopy(self.receipts)
        forged[3]["detail"] = "call 3 (edited)"
        problems = verify_anchored_receipts(forged, cp)
        self.assertTrue(any("tampered" in p for p in problems),
                        problems)

    def test_truncation_detected_extension_is_uncovered(self):
        cp = self.checkpoint()
        problems = verify_anchored_receipts(self.receipts[:8], cp)
        self.assertTrue(any("truncated" in p for p in problems))
        longer = make_receipts(12)
        chain = ReceiptChain(b"k" * 32)
        chain.receipts = copy.deepcopy(self.receipts)
        chain.append(tool="shell", detail="later", decision="executed",
                     reason="ok")
        self.assertEqual(verify_anchored_receipts(chain.receipts, cp),
                         [])
        self.assertEqual(len(longer), 12)

    def test_tampered_checkpoint_detected(self):
        cp = self.checkpoint()
        cp["length"] = 3  # pretend the record was shorter
        problems = verify_checkpoint(cp)
        self.assertTrue(any("tampered" in p or "signature" in p
                            for p in problems), problems)

    def test_rollback_and_fork_refused_at_signing(self):
        cp = self.checkpoint()
        with self.assertRaises(AnchorError):
            self.checkpoint(self.receipts[:5], prev_checkpoint=cp)
        other = make_receipts(12, tool="http_post")
        with self.assertRaises(AnchorError):
            self.checkpoint(other, prev_checkpoint=cp)
        # A genuine extension links to the previous checkpoint.
        chain = ReceiptChain(b"k" * 32)
        chain.receipts = copy.deepcopy(self.receipts)
        chain.append(tool="shell", detail="more", decision="executed",
                     reason="ok")
        cp2 = self.checkpoint(chain.receipts, prev_checkpoint=cp)
        self.assertEqual(cp2["checkpoint_seq"], 1)
        self.assertEqual(cp2["prev_checkpoint_hash"],
                         cp["checkpoint_hash"])
        self.assertEqual(verify_anchored_receipts(chain.receipts, cp2),
                         [])

    def test_invalid_chain_never_checkpointed(self):
        bad = copy.deepcopy(self.receipts)
        bad[0]["detail"] = "edited"
        with self.assertRaises(AnchorError):
            self.checkpoint(bad)

    def test_countersign_and_require_anchor(self):
        anchor = Identity.generate()
        cp = countersign_checkpoint(self.checkpoint(), anchor=anchor)
        self.assertEqual(verify_checkpoint(
            cp, trusted_anchors=[anchor.public_key_hex],
            require_anchor=True), [])
        problems = verify_checkpoint(self.checkpoint(),
                                     require_anchor=True)
        self.assertTrue(any("required" in p for p in problems))
        forged = copy.deepcopy(cp)
        forged["anchor_attestation"]["anchored_at"] += 9999
        self.assertTrue(verify_checkpoint(
            forged, trusted_anchors=[anchor.public_key_hex]))

    def test_policy_and_checkpointer(self):
        policy = CheckpointPolicy(every_n=5, every_seconds=60)
        self.assertFalse(policy.due(length=4, last_length=0,
                                    last_at=100.0, now=110.0))
        self.assertTrue(policy.due(length=5, last_length=0,
                                   last_at=100.0, now=110.0))
        self.assertTrue(policy.due(length=2, last_length=1,
                                   last_at=100.0, now=200.0))
        self.assertFalse(policy.due(length=5, last_length=5,
                                    last_at=100.0, now=9999.0))
        checkpointer = ReceiptCheckpointer(
            signer=self.signer, policy=policy,
            subject_pk=self.subject.public_key_hex, mandate_id="m-1")
        self.assertIsNone(checkpointer.maybe_checkpoint(
            self.receipts[:3], now=1000.0))
        cp = checkpointer.maybe_checkpoint(self.receipts[:6], now=1001.0)
        self.assertEqual(cp["length"], 6)
        self.assertIsNone(checkpointer.maybe_checkpoint(
            self.receipts[:7], now=1002.0))
        cp2 = checkpointer.checkpoint(self.receipts, now=1003.0)
        self.assertEqual(cp2["prev_checkpoint_hash"],
                         cp["checkpoint_hash"])

    def test_anchor_log_inclusion_and_tamper(self):
        anchor = Identity.generate()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "anchor.jsonl"
            log = AnchorLog(anchor=anchor, path=path,
                            trusted_signers=[
                                self.signer.public_key_hex])
            cp = self.checkpoint()
            entry = log.append(cp)
            # Idempotent re-append.
            self.assertEqual(log.append(cp)["seq"], entry["seq"])
            self.assertEqual(len(log), 1)
            proof = log.inclusion_proof(cp["checkpoint_hash"])
            self.assertEqual(verify_inclusion_proof(
                proof, trusted_anchor_pk=anchor.public_key_hex), [])
            forged = copy.deepcopy(proof)
            forged["entry"]["anchored_at"] += 9999
            self.assertTrue(verify_inclusion_proof(
                forged, trusted_anchor_pk=anchor.public_key_hex))
            # Reload from disk verifies the whole log.
            reopened = AnchorLog(anchor=anchor, path=path)
            self.assertEqual(reopened.verify(), [])
            self.assertEqual(reopened.head()["length"], 1)

    def test_checkpoint_size_and_latency(self):
        cp = self.checkpoint()
        size = checkpoint_size_bytes(cp)
        self.assertLess(size, 1024)  # fits a header / token claim
        sign_ms, verify_ms = [], []
        for _ in range(7):
            t0 = time.perf_counter()
            fresh = self.checkpoint()
            sign_ms.append((time.perf_counter() - t0) * 1000)
            t0 = time.perf_counter()
            verify_anchored_receipts(self.receipts, fresh)
            verify_ms.append((time.perf_counter() - t0) * 1000)
        # Generous bounds (pure-Python Ed25519 ~6ms/signature).
        self.assertLess(statistics.median(sign_ms), 100)
        self.assertLess(statistics.median(verify_ms), 100)


class ProviderCheckpointBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        (root / "src").mkdir()
        (root / "out").mkdir()
        self.mandate = Mandate(workspace=str(root), read=["src"],
                               write=["out"], hosts=[HOST],
                               commands=["ls"], budget_calls=100)
        self.owner = Identity.generate()
        self.parent = Identity.generate()
        self.child_id = Identity.generate()
        self.checkpoint_signer = Identity.generate()
        self.registry = RevocationRegistry()
        self.root_mandate = self.mandate.issue(
            issuer=self.owner, subject=self.parent,
            registry=self.registry)
        child_spec = dict(self.mandate.spec)
        child_spec.update(budget_calls=50)
        self.child = self.root_mandate.delegate(
            child_spec, issuer=self.parent, subject=self.child_id,
            budget_calls=50)
        with self.child.session(isolation="plain") as session:
            session.shell(["ls", "src"])
            self.receipts = copy.deepcopy(session.receipts)
            self.checkpoint = session.receipt_checkpoint(
                signer=self.checkpoint_signer)

    def tearDown(self):
        self.td.cleanup()

    def present(self, **kw):
        kw.setdefault("subject", self.child_id)
        kw.setdefault("provider_id", "provider-1")
        kw.setdefault("provider_host", HOST)
        kw.setdefault("action", ACTION)
        kw.setdefault("body", BODY)
        return make_presentation(self.child, **kw)

    def verifier(self, **kw):
        kw.setdefault("trusted_roots", [self.owner.public_key_hex])
        kw.setdefault("registry", self.registry)
        return ProviderVerifier(provider_id="provider-1",
                                provider_host=HOST, **kw)


class TestProviderCheckpoint(ProviderCheckpointBase):
    def test_session_checkpoint_binds_mandate(self):
        self.assertEqual(self.checkpoint["mandate_id"],
                         self.child.mandate_id)
        self.assertEqual(self.checkpoint["chain_hash"],
                         self.child.chain_hash)
        self.assertEqual(self.checkpoint["subject"],
                         self.child_id.public_key_hex)
        self.assertEqual(verify_anchored_receipts(
            self.receipts, self.checkpoint,
            trusted_signers=[self.checkpoint_signer.public_key_hex]),
            [])

    def test_required_checkpoint_flow(self):
        verifier = self.verifier(
            trusted_checkpoint_signers=[
                self.checkpoint_signer.public_key_hex],
            require_receipt_checkpoint=True)
        # No checkpoint -> denied.
        decision = verifier.verify(self.present(), action=ACTION,
                                   body=BODY)
        self.assertFalse(decision.allowed)
        self.assertIn("checkpoint required", decision.reasons[0])
        # With checkpoint -> allowed and flagged verified.
        decision = verifier.verify(
            self.present(receipt_checkpoint=self.checkpoint),
            action=ACTION, body=BODY)
        self.assertTrue(decision.allowed, decision.reasons)
        self.assertTrue(decision.receipt_checkpoint_verified)

    def test_untrusted_checkpoint_signer_denied(self):
        verifier = self.verifier(
            trusted_checkpoint_signers=[
                Identity.generate().public_key_hex],
            require_receipt_checkpoint=True)
        decision = verifier.verify(
            self.present(receipt_checkpoint=self.checkpoint),
            action=ACTION, body=BODY)
        self.assertFalse(decision.allowed)
        self.assertIn("checkpoint", decision.reasons[0])

    def test_checkpoint_for_other_mandate_cannot_present(self):
        other = make_checkpoint(
            self.receipts, signer=self.checkpoint_signer,
            subject_pk=self.child_id.public_key_hex,
            mandate_id="someone-else",
            chain_hash=self.child.chain_hash)
        with self.assertRaises(Exception):
            self.present(receipt_checkpoint=other)


class TestReputation(unittest.TestCase):
    def setUp(self):
        self.signer = Identity.generate()
        self.subject = Identity.generate()
        self.root = Identity.generate()
        self.book = ReputationBook(trusted_checkpoint_signers=[
            self.signer.public_key_hex])
        self.now = time.time()

    def anchored_batch(self, receipts, mandate_id="m-1"):
        return make_checkpoint(
            receipts, signer=self.signer,
            subject_pk=self.subject.public_key_hex,
            mandate_id=mandate_id)

    def test_new_identity_is_prior_not_unknown_pass(self):
        score = self.book(self.subject.public_key_hex,
                          self.root.public_key_hex)
        self.assertEqual(score, 0.10)

    def test_unanchored_farming_buys_almost_nothing(self):
        receipts = make_receipts(500)
        self.book.record_receipts(self.subject.public_key_hex,
                                  self.root.public_key_hex, receipts)
        explanation = self.book.explain(self.subject.public_key_hex,
                                        self.root.public_key_hex)
        self.assertLessEqual(explanation["good_weight"], 2.0)
        self.assertLess(explanation["score"], 0.20)

    def test_anchored_batch_counts_and_dedups(self):
        receipts = make_receipts(20)
        cp = self.anchored_batch(receipts)
        first = self.book.record_receipts(
            self.subject.public_key_hex, self.root.public_key_hex,
            receipts, checkpoint=cp)
        self.assertEqual(first["counted"], 20)
        again = self.book.record_receipts(
            self.subject.public_key_hex, self.root.public_key_hex,
            receipts, checkpoint=cp)
        self.assertEqual(again["counted"], 0)
        self.assertEqual(again["skipped_duplicate"], 20)
        explanation = self.book.explain(self.subject.public_key_hex,
                                        self.root.public_key_hex)
        self.assertEqual(explanation["anchored_receipts"], 20)
        self.assertGreater(explanation["score"], 0.10)

    def test_anchoring_upgrades_unanchored_delta(self):
        receipts = make_receipts(10)
        self.book.record_receipts(self.subject.public_key_hex,
                                  self.root.public_key_hex, receipts)
        before = self.book.explain(self.subject.public_key_hex,
                                   self.root.public_key_hex)
        self.book.record_receipts(
            self.subject.public_key_hex, self.root.public_key_hex,
            receipts, checkpoint=self.anchored_batch(receipts))
        after = self.book.explain(self.subject.public_key_hex,
                                  self.root.public_key_hex)
        self.assertGreater(after["good_weight"], before["good_weight"])
        self.assertAlmostEqual(after["good_weight"], 10.0, places=3)

    def test_bad_anchor_rejected(self):
        receipts = make_receipts(5)
        forged = copy.deepcopy(receipts)
        forged[0]["detail"] = "edited"
        cp = self.anchored_batch(receipts)
        with self.assertRaises(ReputationError):
            self.book.record_receipts(
                self.subject.public_key_hex, self.root.public_key_hex,
                forged, checkpoint=cp)
        untrusted = make_checkpoint(
            receipts, signer=Identity.generate(),
            subject_pk=self.subject.public_key_hex, mandate_id="m-1")
        with self.assertRaises(ReputationError):
            self.book.record_receipts(
                self.subject.public_key_hex, self.root.public_key_hex,
                receipts, checkpoint=untrusted)

    def test_daily_mandate_cap_limits_burst(self):
        receipts = make_receipts(200)
        self.book.record_receipts(
            self.subject.public_key_hex, self.root.public_key_hex,
            receipts, checkpoint=self.anchored_batch(receipts))
        explanation = self.book.explain(self.subject.public_key_hex,
                                        self.root.public_key_hex)
        self.assertLessEqual(explanation["good_weight"], 25.0)
        # Same-day burst cannot reach the established band.
        self.assertLess(explanation["score"], 0.60)

    def test_established_identity_scores_high(self):
        old = self.now - 90 * 86400
        for i in range(12):
            self.book.record_provider_outcome(
                self.subject.public_key_hex, self.root.public_key_hex,
                provider_id=f"provider-{i}", outcome="success",
                verification_id=f"v-{i}", amount_units=10, ts=old + i)
        receipts = make_receipts(20)
        self.book.record_receipts(
            self.subject.public_key_hex, self.root.public_key_hex,
            receipts, checkpoint=self.anchored_batch(receipts),
            now=old + 100)
        # Receipt timestamps are 'now' at creation; age comes from
        # the old provider outcomes. Score at present time.
        score = self.book.score(self.subject.public_key_hex,
                                self.root.public_key_hex, now=self.now)
        self.assertGreater(score, 0.70, self.book.explain(
            self.subject.public_key_hex, self.root.public_key_hex,
            now=self.now))

    def test_severe_refusals_and_revocation_penalize(self):
        receipts = make_receipts(
            6, executed=False, tool="http_post",
            reason="secret-labeled data cannot flow to a sink")
        self.book.record_receipts(
            self.subject.public_key_hex, self.root.public_key_hex,
            receipts, checkpoint=self.anchored_batch(receipts))
        explanation = self.book.explain(self.subject.public_key_hex,
                                        self.root.public_key_hex)
        self.assertEqual(explanation["severe_refusals"], 6)
        self.assertLess(explanation["score"], 0.10)
        registry = RevocationRegistry()
        record = registry.revoke("m-1", by=self.root,
                                 reason="compromised")
        self.book.record_revocation(
            record, subject_pk=self.subject.public_key_hex,
            root_issuer_pk=self.root.public_key_hex)
        after = self.book.explain(self.subject.public_key_hex,
                                  self.root.public_key_hex)
        self.assertEqual(after["revocations"], 1)
        self.assertLess(after["score"], explanation["score"] * 0.5)
        # Duplicate revocation does not double-count.
        self.assertFalse(self.book.record_revocation(
            record, subject_pk=self.subject.public_key_hex,
            root_issuer_pk=self.root.public_key_hex)["counted"])

    def test_root_inheritance_capped_and_voided_by_bad_evidence(self):
        old = self.now - 90 * 86400
        for i in range(12):
            self.book.record_provider_outcome(
                self.root.public_key_hex, None,
                provider_id=f"provider-{i}", outcome="success",
                verification_id=f"root-v-{i}", amount_units=10,
                ts=old + i)
        child = Identity.generate()
        inherited = self.book.score(child.public_key_hex,
                                    self.root.public_key_hex,
                                    now=self.now)
        self.assertGreater(inherited, 0.10)
        self.assertLessEqual(inherited, 0.60)
        # Net-negative own evidence voids inheritance.
        receipts = make_receipts(
            4, executed=False, tool="http_post",
            reason="secret-labeled data cannot flow to a sink")
        self.book.record_receipts(
            child.public_key_hex, self.root.public_key_hex, receipts,
            checkpoint=make_checkpoint(
                receipts, signer=self.signer,
                subject_pk=child.public_key_hex, mandate_id="m-1"))
        score = self.book.score(child.public_key_hex,
                                self.root.public_key_hex, now=self.now)
        self.assertLess(score, 0.10)


class TestReputationProviderFloor(ProviderCheckpointBase):
    def test_book_drives_provider_floor(self):
        book = ReputationBook(trusted_checkpoint_signers=[
            self.checkpoint_signer.public_key_hex])
        verifier = self.verifier(reputation=book, min_reputation=0.5)
        # Fresh identity: prior score, denied by floor (not unknown).
        decision = verifier.verify(self.present(), action=ACTION,
                                   body=BODY)
        self.assertFalse(decision.allowed)
        self.assertIn("reputation", decision.reasons[0])
        self.assertEqual(decision.reputation_score, 0.10)
        # Established history clears the floor.
        old = time.time() - 90 * 86400
        for i in range(12):
            book.record_provider_outcome(
                self.child_id.public_key_hex,
                self.owner.public_key_hex,
                provider_id=f"provider-{i}", outcome="success",
                verification_id=f"floor-v-{i}", amount_units=10,
                ts=old + i)
        decision = verifier.verify(self.present(), action=ACTION,
                                   body=BODY)
        self.assertTrue(decision.allowed, decision.reasons)
        self.assertGreater(decision.reputation_score, 0.5)


if __name__ == "__main__":
    unittest.main()
