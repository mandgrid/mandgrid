"""Iteration 17: agent commerce spending mandates.

Spend grant compilation, delegation attenuation, shared-ledger
authorization (sibling/multi-merchant/concurrent double-spend),
approval threshold, idempotency vs replay, capture/void/expiry,
bps fee mock, dispute evidence bundle, fake merchant HTTP server.
"""

import copy
import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from mandgrid import Identity, Mandate, RevocationRegistry
from mandgrid.commerce import (CommerceAuthorizer, CommerceError,
                               FakeMerchantServer, fee_minor,
                               make_approval,
                               make_purchase_presentation,
                               verify_authorization,
                               verify_evidence_bundle)
from mandgrid.delegation import DelegationError, _canonical, \
    _link_body, _sign_link, verify_chain
from mandgrid.kernel import MandateError, compile_mandate
from mandgrid.provider import PRESENTATION_HEADER, encode_presentation

SPEND = {"currency": "USD", "total_minor": 50000,
         "per_transaction_minor": 10000,
         "approval_threshold_minor": 5000,
         "merchants": ["shop.example", "books.example"],
         "categories": ["books", "software"],
         "category_limits_minor": {"books": 20000}}
CHILD_SPEND = dict(SPEND, total_minor=20000)


class CommerceBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        (root / "src").mkdir()
        self.root = root
        self.mandate = Mandate(
            workspace=str(root), read=["src"],
            hosts=["shop.example", "books.example"],
            commands=["ls"], budget_calls=100, spend=SPEND)
        self.owner = Identity.generate()
        self.parent = Identity.generate()
        self.child_id = Identity.generate()
        self.registry = RevocationRegistry()
        self.root_mandate = self.mandate.issue(
            issuer=self.owner, subject=self.parent,
            registry=self.registry)
        self.child = self._delegate(CHILD_SPEND, self.child_id)
        self.authorizer = CommerceAuthorizer(
            identity=Identity.generate(),
            trusted_roots=[self.owner.public_key_hex],
            registry=self.registry)

    def tearDown(self):
        self.td.cleanup()

    def _delegate(self, spend, subject, **kw):
        spec = dict(self.mandate.spec)
        if spend is None:
            spec.pop("spend", None)
        else:
            spec["spend"] = spend
        return self.root_mandate.delegate(
            spec, issuer=self.parent, subject=subject,
            budget_calls=kw.get("budget_calls", 40))

    def present(self, amount=2500, key="k1", merchant="shop.example",
                category="books", currency="USD", delegated=None,
                subject=None, **kw):
        return make_purchase_presentation(
            delegated or self.child, subject=subject or self.child_id,
            merchant_id=merchant, category=category,
            amount_minor=amount, currency=currency,
            idempotency_key=key, **kw)

    def authorize(self, token, **kw):
        return self.authorizer.authorize(token, **kw)


class TestSpendCompileAndAttenuation(CommerceBase):
    def test_spend_validation(self):
        base = dict(self.mandate.spec)
        bad = [
            dict(SPEND, total_minor=500.0),          # float money
            dict(SPEND, total_minor=True),           # bool money
            dict(SPEND, merchants=["*.example"]),    # wildcard
            dict(SPEND, merchants=[]),               # empty allowlist
            dict(SPEND, per_transaction_minor=99999),
            dict(SPEND, approval_threshold_minor=9999),  # > per-tx? no:
            # 9999 < 10000, so use a truly dead threshold below
            dict(SPEND, currency="usd"),
            dict(SPEND, category_limits_minor={"food": 100}),
            dict(SPEND, surprise=1),
        ]
        bad[5] = dict(SPEND, approval_threshold_minor=10001)
        for spend in bad:
            spec = dict(base, spend=spend)
            with self.assertRaises(MandateError, msg=str(spend)):
                compile_mandate(spec)
        caps = compile_mandate(base)
        self.assertEqual(caps.spend.total_minor, 50000)
        self.assertEqual(caps.spend.merchants,
                         frozenset(SPEND["merchants"]))

    def test_delegation_only_narrows_spend(self):
        widening = [
            dict(CHILD_SPEND, total_minor=50001),
            dict(CHILD_SPEND, per_transaction_minor=10001),
            # raising the autonomous ceiling is widening
            dict(CHILD_SPEND, approval_threshold_minor=5001),
            dict(CHILD_SPEND, merchants=SPEND["merchants"]
                 + ["evil.example"]),
            dict(CHILD_SPEND, categories=SPEND["categories"]
                 + ["food"]),
            dict(CHILD_SPEND, currency="EUR"),
            # dropping the parent's category limit while keeping
            # the category is widening
            {k: v for k, v in CHILD_SPEND.items()
             if k != "category_limits_minor"},
            dict(CHILD_SPEND,
                 category_limits_minor={"books": 20001}),
        ]
        for spend in widening:
            with self.assertRaises(DelegationError, msg=str(spend)):
                self._delegate(spend, Identity.generate(),
                               budget_calls=5)
        # Narrowing and dropping spend entirely are both fine.
        narrow = dict(CHILD_SPEND, total_minor=1000,
                      merchants=["shop.example"],
                      categories=["books"],
                      approval_threshold_minor=100)
        self._delegate(narrow, Identity.generate(), budget_calls=5)
        no_spend = self._delegate(None, Identity.generate(),
                                  budget_calls=5)
        self.assertIsNone(no_spend.compile().spend)

    def test_delegation_cannot_invent_spend(self):
        mandate = Mandate(workspace=str(self.root), read=["src"],
                          hosts=["shop.example"], commands=["ls"])
        root = mandate.issue(issuer=self.owner, subject=self.parent,
                             registry=self.registry)
        spec = dict(mandate.spec, spend=CHILD_SPEND)
        with self.assertRaises(DelegationError):
            root.delegate(spec, issuer=self.parent,
                          subject=Identity.generate(), budget_calls=5)

    def test_forged_widening_chain_fails_verification(self):
        spec = dict(self.mandate.spec)
        spec["spend"] = dict(SPEND, total_minor=999999)
        spec["expires_at"] = self.root_mandate.spec["expires_at"]
        spec.pop("ttl_seconds", None)
        link = _sign_link(_link_body(
            mandate_id="f" * 64, spec=spec,
            issuer_pk=self.parent.public_key_hex,
            subject_pk=self.child_id.public_key_hex,
            parent_id=self.root_mandate.mandate_id,
            issued_at=round(time.time(), 3)), self.parent)
        chain = self.root_mandate.chain + [link]
        problems = verify_chain(chain, self.owner.public_key_hex)
        self.assertTrue(any("spend total" in p for p in problems),
                        problems)


class TestAuthorize(CommerceBase):
    def test_in_scope_purchase_capture_and_bundle(self):
        token = self.present(amount=10000, key="big",
                             approval=make_approval(
                                 self.owner,
                                 mandate_id=self.child.mandate_id,
                                 merchant_id="shop.example",
                                 category="books", amount_minor=10000,
                                 currency="USD",
                                 idempotency_key="big"))
        decision = self.authorize(token)
        self.assertTrue(decision["allowed"], decision["reasons"])
        self.assertEqual(decision["fee_minor"], 25)  # $100 @ 25bps
        self.assertEqual(decision["budget_remaining_minor"], 10000)
        capture = self.authorizer.capture(
            decision["auth_id"], merchant_id="shop.example")
        self.assertTrue(capture["captured"])
        self.assertEqual(capture["settlement"]["merchant_net_minor"],
                         9975)
        self.assertEqual(self.authorizer.fees_minor("USD"), 25)
        self.assertEqual(
            self.authorizer.captured_volume_minor("USD"), 10000)
        bundle = {"chain": token["chain"], "presentation": token,
                  "authorization": decision["authorization"],
                  "settlement": capture["settlement"]}
        self.assertEqual(verify_evidence_bundle(
            bundle, trusted_root_pk=self.owner.public_key_hex,
            authorizer_pk=self.authorizer.identity.public_key_hex), [])

    def test_out_of_scope_cannot_be_presented(self):
        with self.assertRaises(CommerceError):
            self.present(merchant="evil.example")
        with self.assertRaises(CommerceError):
            self.present(category="food")
        with self.assertRaises(CommerceError):
            self.present(amount=10001)  # per-transaction cap
        with self.assertRaises(CommerceError):
            self.present(currency="EUR")
        with self.assertRaises(CommerceError):
            self.present(amount=0)
        no_spend = self._delegate(None, Identity.generate(),
                                  budget_calls=5)
        with self.assertRaises(CommerceError):
            make_purchase_presentation(
                no_spend, subject=Identity.generate(),
                merchant_id="shop.example", category="books",
                amount_minor=100, currency="USD",
                idempotency_key="x")

    def test_forged_scope_presentation_denied(self):
        token = self.present()
        token["intent"]["merchant_id"] = "evil.example"
        signed = {k: v for k, v in token.items() if k != "signature"}
        token["signature"] = self.child_id.sign(
            _canonical(signed)).hex()
        decision = self.authorize(token)
        self.assertFalse(decision["allowed"])
        self.assertIn("outside mandate", decision["reasons"][0])

    def test_total_and_category_caps(self):
        # books category limit is 20000 = child total; use software
        # to hit the total cap, books to hit the category cap on a
        # fresh authorizer state via a second child.
        for i in range(4):
            d = self.authorize(self.present(
                amount=5000, key=f"s{i}", category="software"))
            self.assertTrue(d["allowed"], d["reasons"])
        d = self.authorize(self.present(amount=1, key="over",
                                        category="software"))
        self.assertFalse(d["allowed"])
        self.assertIn("spend cap exceeded", d["reasons"][0])
        self.assertEqual(d["budget_remaining_minor"], 0)

    def test_category_limit_below_total(self):
        spend = dict(CHILD_SPEND, total_minor=50000,
                     category_limits_minor={"books": 6000})
        # parent total is 50000, category limit must attenuate:
        # parent books limit is 20000, 6000 narrows fine.
        subject = Identity.generate()
        child = self._delegate(spend, subject, budget_calls=5)
        token = make_purchase_presentation(
            child, subject=subject, merchant_id="shop.example",
            category="books", amount_minor=5000, currency="USD",
            idempotency_key="c1")
        self.assertTrue(self.authorize(token)["allowed"])
        token = make_purchase_presentation(
            child, subject=subject, merchant_id="shop.example",
            category="books", amount_minor=2000, currency="USD",
            idempotency_key="c2")
        d = self.authorize(token)
        self.assertFalse(d["allowed"])
        self.assertIn("category", d["reasons"][0])

    def test_sibling_and_multi_merchant_double_spend(self):
        # The child cap is shared across merchants, and every
        # sibling draws the ancestor cap in the same ledger:
        # 10000 (this child, two merchants) + 20000 (sibling 2)
        # + 20000 (sibling 3, truncated by the parent cap) must
        # stop exactly at the parent's 50000.
        d1 = self.authorize(self.present(amount=5000, key="m1",
                                         merchant="shop.example",
                                         category="software"))
        d2 = self.authorize(self.present(amount=5000, key="m2",
                                         merchant="books.example",
                                         category="software"))
        self.assertTrue(d1["allowed"] and d2["allowed"])
        # sibling with its own 20000 cap: parent remaining is
        # 50000-10000; sibling spending 20000 is fine, but a third
        # sibling then hits the ancestor cap.
        sib2_id, sib3_id = Identity.generate(), Identity.generate()
        sib2 = self._delegate(CHILD_SPEND, sib2_id, budget_calls=5)
        sib3 = self._delegate(CHILD_SPEND, sib3_id, budget_calls=5)
        for sib, sid, key in ((sib2, sib2_id, "sib2"),
                              (sib3, sib3_id, "sib3")):
            for j in range(4):
                token = make_purchase_presentation(
                    sib, subject=sid, merchant_id="shop.example",
                    category="software", amount_minor=5000,
                    currency="USD", idempotency_key=f"{key}-{j}")
                d = self.authorize(token)
                if key == "sib2":
                    self.assertTrue(d["allowed"], d["reasons"])
        # parent spent: 10000 + 20000 + up to 20000 = 50000 cap;
        # sib3's later purchases must have been refused at the
        # ancestor once the parent cap filled.
        self.assertLessEqual(
            self.authorizer.spent_minor(self.root_mandate.mandate_id),
            50000)
        self.assertEqual(
            self.authorizer.spent_minor(self.root_mandate.mandate_id),
            50000)

    def test_concurrent_authorizations_cannot_overspend(self):
        tokens = [self.present(amount=5000, key=f"t{i}",
                               category="software")
                  for i in range(8)]  # cap 20000: exactly 4 fit
        results = []
        threads = [threading.Thread(
            target=lambda t=t: results.append(self.authorize(t)))
            for t in tokens]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        allowed = [r for r in results if r["allowed"]]
        self.assertEqual(len(allowed), 4)
        self.assertEqual(
            self.authorizer.spent_minor(self.child.mandate_id), 20000)

    def test_replay_denied_idempotent_retry_allowed(self):
        token = self.present(key="retry")
        d1 = self.authorize(token)
        self.assertTrue(d1["allowed"])
        replay = self.authorize(token)
        self.assertFalse(replay["allowed"])
        self.assertIn("replayed", replay["reasons"][0])
        retry = self.authorize(self.present(key="retry"))
        self.assertTrue(retry["allowed"])
        self.assertTrue(retry["idempotent_replay"])
        self.assertEqual(retry["auth_id"], d1["auth_id"])
        self.assertEqual(
            self.authorizer.spent_minor(self.child.mandate_id), 2500)
        conflict = self.authorize(self.present(amount=3000,
                                               key="retry"))
        self.assertFalse(conflict["allowed"])
        self.assertIn("idempotency", conflict["reasons"][0])


class TestApprovalRevocationReputation(CommerceBase):
    def _approval(self, approver, amount=8000, key="a1"):
        return make_approval(
            approver, mandate_id=self.child.mandate_id,
            merchant_id="shop.example", category="software",
            amount_minor=amount, currency="USD",
            idempotency_key=key)

    def test_above_threshold_needs_owner_approval(self):
        with self.assertRaises(CommerceError):
            self.present(amount=8000, key="a1", category="software")
        # Parent agent's approval is not owner approval.
        token = self.present(amount=8000, key="a1",
                             category="software",
                             approval=self._approval(self.parent))
        d = self.authorize(token)
        self.assertFalse(d["allowed"])
        self.assertIn("root issuer", d["reasons"][0])
        # Owner approval for a different amount does not match.
        token = self.present(amount=8000, key="a1",
                             category="software",
                             approval=self._approval(self.owner,
                                                     amount=7000))
        self.assertFalse(self.authorize(token)["allowed"])
        # Correct owner approval passes.
        token = self.present(amount=8000, key="a1",
                             category="software",
                             approval=self._approval(self.owner))
        d = self.authorize(token)
        self.assertTrue(d["allowed"], d["reasons"])

    def test_approval_is_single_use(self):
        approval = self._approval(self.owner)
        token = self.present(amount=8000, key="a1",
                             category="software", approval=approval)
        d = self.authorize(token)
        self.assertTrue(d["allowed"])
        self.authorizer.void(d["auth_id"], merchant_id="shop.example")
        # Same approval + same idempotency key after void: the
        # key pins the voided outcome (and the approval nonce was
        # consumed); it must not authorize again either way.
        token2 = self.present(amount=8000, key="a1",
                              category="software", approval=approval)
        d2 = self.authorize(token2)
        self.assertFalse(d2["allowed"])
        self.assertIn("idempotency key already used",
                      d2["reasons"][0])

    def test_revocation_denies(self):
        self.child.revoke(by=self.parent, reason="skill compromised")
        d = self.authorize(self.present())
        self.assertFalse(d["allowed"])
        self.assertIn("revoked", d["reasons"][0])

    def test_root_revocation_denies_child(self):
        self.root_mandate.revoke(by=self.owner)
        d = self.authorize(self.present())
        self.assertFalse(d["allowed"])
        self.assertIn("revoked", d["reasons"][0])

    def test_expired_presentation_and_mandate(self):
        token = self.present()
        d = self.authorize(token, now=time.time() + 3600)
        self.assertFalse(d["allowed"])
        self.assertIn("expired", d["reasons"][0])
        token = self.present(key="long", ttl_seconds=7200)
        d = self.authorize(token, now=time.time() + 3700)
        self.assertFalse(d["allowed"])  # mandate ttl is 3600

    def test_reputation_floor(self):
        authorizer = CommerceAuthorizer(
            identity=Identity.generate(),
            trusted_roots=[self.owner.public_key_hex],
            registry=self.registry,
            reputation=lambda subject, root: 0.10,
            min_reputation=0.5)
        d = authorizer.authorize(self.present())
        self.assertFalse(d["allowed"])
        self.assertIn("reputation", d["reasons"][0])
        authorizer.reputation = lambda subject, root: 0.9
        d = authorizer.authorize(self.present(key="k2"))
        self.assertTrue(d["allowed"], d["reasons"])
        self.assertEqual(d["reputation_score"], 0.9)

    def test_untrusted_root_denied(self):
        authorizer = CommerceAuthorizer(
            identity=Identity.generate(), trusted_roots=[],
            registry=self.registry)
        d = authorizer.authorize(self.present())
        self.assertFalse(d["allowed"])
        self.assertIn("not trusted", d["reasons"][0])


class TestCaptureVoidFee(CommerceBase):
    def test_void_releases_reservation(self):
        d = self.authorize(self.present(amount=5000, key="v1",
                                        category="software"))
        self.assertTrue(d["allowed"])
        void = self.authorizer.void(d["auth_id"],
                                    merchant_id="shop.example")
        self.assertTrue(void["voided"])
        self.assertEqual(
            self.authorizer.spent_minor(self.child.mandate_id), 0)
        capture = self.authorizer.capture(d["auth_id"],
                                          merchant_id="shop.example")
        self.assertFalse(capture["captured"])
        # Budget is back: the same purchase fits again under a new
        # idempotency key.
        d2 = self.authorize(self.present(amount=5000, key="v2",
                                         category="software"))
        self.assertTrue(d2["allowed"])

    def test_capture_idempotent_and_void_after_capture_denied(self):
        d = self.authorize(self.present())
        c1 = self.authorizer.capture(d["auth_id"],
                                     merchant_id="shop.example")
        c2 = self.authorizer.capture(d["auth_id"],
                                     merchant_id="shop.example")
        self.assertTrue(c1["captured"] and c2["captured"])
        self.assertTrue(c2["idempotent_replay"])
        self.assertEqual(self.authorizer.fees_minor("USD"),
                         d["fee_minor"])  # charged once
        void = self.authorizer.void(d["auth_id"],
                                    merchant_id="shop.example")
        self.assertFalse(void["voided"])
        wrong = self.authorizer.capture(d["auth_id"],
                                        merchant_id="books.example")
        self.assertFalse(wrong["captured"])

    def test_authorization_expiry_releases(self):
        authorizer = CommerceAuthorizer(
            identity=Identity.generate(),
            trusted_roots=[self.owner.public_key_hex],
            registry=self.registry, auth_ttl_seconds=60)
        now = time.time()
        d = authorizer.authorize(self.present(), now=now)
        self.assertTrue(d["allowed"])
        capture = authorizer.capture(d["auth_id"],
                                     merchant_id="shop.example",
                                     now=now + 120)
        self.assertFalse(capture["captured"])
        self.assertIn("expired", capture["reasons"][0])
        self.assertEqual(
            authorizer.spent_minor(self.child.mandate_id), 0)

    def test_fee_band_and_math(self):
        self.assertEqual(fee_minor(10000, 10), 10)
        self.assertEqual(fee_minor(10000, 50), 50)
        self.assertEqual(fee_minor(2500, 25), 7)   # ceil(6.25)
        self.assertEqual(fee_minor(100, 25), 1)     # minimum 1 minor
        for bps in (9, 51):
            with self.assertRaises(CommerceError):
                CommerceAuthorizer(identity=Identity.generate(),
                                   fee_bps=bps)

    def test_verify_authorization_tamper(self):
        d = self.authorize(self.present())
        auth = d["authorization"]
        pk = self.authorizer.identity.public_key_hex
        self.assertEqual(verify_authorization(
            auth, authorizer_pk=pk, merchant_id="shop.example",
            amount_minor=2500, currency="USD"), [])
        tampered = dict(auth, amount_minor=9999)
        problems = verify_authorization(
            tampered, authorizer_pk=pk, merchant_id="shop.example",
            amount_minor=9999, currency="USD")
        self.assertIn("bad authorizer signature", problems)
        problems = verify_authorization(
            auth, authorizer_pk=pk, merchant_id="books.example",
            amount_minor=2500, currency="USD")
        self.assertTrue(any("another merchant" in p
                            for p in problems))


class TestMerchantServerAndEvidence(CommerceBase):
    def _post(self, server, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", server.port,
                                          timeout=10)
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers[PRESENTATION_HEADER] = encode_presentation(token)
        conn.request("POST", "/v1/purchase", body=b"{}",
                     headers=headers)
        resp = conn.getresponse()
        payload = json.loads(resp.read())
        conn.close()
        return resp.status, payload

    def test_fake_merchant_round_trip_and_bundle(self):
        with FakeMerchantServer(self.authorizer,
                                merchant_id="shop.example") as server:
            status, payload = self._post(server)
            self.assertEqual(status, 401)
            # Presentation addressed to another merchant: refused
            # before any reservation is made.
            status, payload = self._post(
                server, self.present(merchant="books.example",
                                     key="wrong-shop"))
            self.assertEqual(status, 403)
            self.assertEqual(
                self.authorizer.spent_minor(self.child.mandate_id), 0)
            status, payload = self._post(server, self.present())
            self.assertEqual(status, 200, payload)
            self.assertTrue(payload["ok"])
            bundle = payload["bundle"]
            self.assertEqual(verify_evidence_bundle(
                bundle, trusted_root_pk=self.owner.public_key_hex,
                authorizer_pk=self.authorizer.identity
                .public_key_hex,
                merchant_pk=server.identity.public_key_hex), [])
            self.assertEqual(len(server.orders), 1)

    def test_evidence_bundle_tampering_detected(self):
        with FakeMerchantServer(self.authorizer,
                                merchant_id="shop.example") as server:
            status, payload = self._post(server, self.present())
            self.assertEqual(status, 200)
            bundle = payload["bundle"]
            kw = dict(trusted_root_pk=self.owner.public_key_hex,
                      authorizer_pk=self.authorizer.identity
                      .public_key_hex,
                      merchant_pk=server.identity.public_key_hex)
            tampered = copy.deepcopy(bundle)
            tampered["settlement"]["amount_minor"] = 1
            problems = verify_evidence_bundle(tampered, **kw)
            self.assertTrue(problems)
            tampered = copy.deepcopy(bundle)
            tampered["merchant_receipt"]["amount_minor"] = 1
            problems = verify_evidence_bundle(tampered, **kw)
            self.assertTrue(any("receipt" in p for p in problems),
                            problems)
            tampered = copy.deepcopy(bundle)
            tampered["presentation"]["intent"]["amount_minor"] = 1
            problems = verify_evidence_bundle(tampered, **kw)
            self.assertTrue(problems)


if __name__ == "__main__":
    unittest.main()
