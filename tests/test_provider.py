"""Iteration 14: provider verification API.

A provider accepts mandated agents per-request: chain/attested
presentation, scope, revocation, budget ledger, replay, reputation,
metering, fake provider HTTP server, verification latency.
"""

import copy
import http.client
import json
import statistics
import tempfile
import time
import unittest
from pathlib import Path

from mandgrid import Identity, Mandate, RevocationRegistry
from mandgrid.provider import (FakeProviderServer, ProviderError,
                               ProviderVerifier, decode_presentation,
                               encode_presentation, make_presentation)

HOST = "api.provider.example"
ACTION = {"kind": "http", "method": "POST", "path": "/v1/orders"}
BODY = b'{"item": "book", "qty": 1}'


class ProviderBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        (root / "src").mkdir()
        (root / "out").mkdir()
        self.mandate = Mandate(
            workspace=str(root), read=["src"], write=["out"],
            hosts=[HOST, "api.example.com"], commands=["ls"],
            budget_calls=100, host_budgets={HOST: 5},
            mcp_servers=["shop"], mcp_tools={"shop": ["search"]})
        self.owner = Identity.generate()      # trust root
        self.parent = Identity.generate()
        self.child_id = Identity.generate()
        self.attestor = Identity.generate()
        self.registry = RevocationRegistry()
        self.root_mandate = self.mandate.issue(
            issuer=self.owner, subject=self.parent,
            registry=self.registry)
        child_spec = dict(self.mandate.spec)
        child_spec.update(hosts=[HOST], budget_calls=50)
        self.child = self.root_mandate.delegate(
            child_spec, issuer=self.parent, subject=self.child_id,
            budget_calls=50)
        self.verifier = ProviderVerifier(
            provider_id="provider-1", provider_host=HOST,
            trusted_roots=[self.owner.public_key_hex],
            trusted_attestors=[self.attestor.public_key_hex],
            registry=self.registry)

    def tearDown(self):
        self.td.cleanup()

    def present(self, **kw):
        kw.setdefault("subject", self.child_id)
        kw.setdefault("provider_id", "provider-1")
        kw.setdefault("provider_host", HOST)
        kw.setdefault("action", ACTION)
        kw.setdefault("body", BODY)
        return make_presentation(self.child, **kw)

    def verify(self, token, **kw):
        kw.setdefault("action", ACTION)
        kw.setdefault("body", BODY)
        return self.verifier.verify(token, **kw)


class TestChainMode(ProviderBase):
    def test_in_scope_request_allowed_and_metered(self):
        decision = self.verify(self.present(amount_units=2))
        self.assertTrue(decision.allowed, decision.reasons)
        self.assertEqual(decision.budget_remaining_units, 3)  # cap 5
        self.assertEqual(decision.charge_usd, 0.005)
        self.assertEqual(self.verifier.verifications, 1)
        self.assertEqual(self.verifier.charges_usd, 0.005)

    def test_out_of_scope_action_cannot_be_presented(self):
        with self.assertRaises(ProviderError):
            self.present(action={"kind": "mcp", "server": "shop",
                                 "tool": "refund"})  # not granted
        with self.assertRaises(ProviderError):
            self.present(provider_host="evil.example.net")

    def test_forged_scope_claim_rejected(self):
        # Agent hand-builds a token claiming a tool it does not hold,
        # signing it correctly: chain verification + scope check on
        # the real leaf mandate must still refuse.
        token = self.present()
        token["action"] = {"kind": "mcp", "server": "shop",
                           "tool": "refund"}
        from mandgrid.delegation import _canonical
        token["request_hash"] = __import__(
            "mandgrid.provider", fromlist=["_request_hash"]
        )._request_hash(token["action"], BODY)
        signed = {k: v for k, v in token.items() if k != "signature"}
        token["signature"] = self.child_id.sign(
            _canonical(signed)).hex()
        decision = self.verify(token, action=token["action"])
        self.assertFalse(decision.allowed)
        self.assertIn("outside mandate", decision.reasons[0])

    def test_tampered_chain_rejected(self):
        token = self.present()
        token = copy.deepcopy(token)
        token["chain"][-1]["spec"]["hosts"] = [HOST, "evil.example.net"]
        # Re-sign presentation so only chain integrity can catch it.
        from mandgrid.delegation import _canonical
        signed = {k: v for k, v in token.items() if k != "signature"}
        token["signature"] = self.child_id.sign(
            _canonical(signed)).hex()
        decision = self.verify(token)
        self.assertFalse(decision.allowed)

    def test_untrusted_root_rejected(self):
        other = ProviderVerifier(
            provider_id="provider-1", provider_host=HOST,
            trusted_roots=[Identity.generate().public_key_hex],
            registry=self.registry)
        decision = other.verify(self.present(), action=ACTION, body=BODY)
        self.assertFalse(decision.allowed)
        self.assertIn("not trusted", decision.reasons[0])

    def test_revoked_mandate_rejected(self):
        self.assertTrue(self.verify(self.present()).allowed)
        self.child.revoke(by=self.parent, reason="skill compromised")
        decision = self.verify(self.present())
        self.assertFalse(decision.allowed)
        self.assertIn("revoked", decision.reasons[0])

    def test_budget_ledger_enforces_cap(self):
        for _ in range(5):
            self.assertTrue(self.verify(self.present()).allowed)
        decision = self.verify(self.present())
        self.assertFalse(decision.allowed)
        self.assertIn("budget exceeded", decision.reasons[0])
        self.assertEqual(decision.budget_remaining_units, 0)

    def test_replay_rejected(self):
        token = self.present()
        self.assertTrue(self.verify(token).allowed)
        decision = self.verify(token)
        self.assertFalse(decision.allowed)
        self.assertIn("replayed", decision.reasons[0])

    def test_body_binding(self):
        decision = self.verify(self.present(), body=b'{"qty": 999}')
        self.assertFalse(decision.allowed)
        self.assertIn("request hash", decision.reasons[0])

    def test_expired_presentation_rejected(self):
        token = self.present(ttl_seconds=10, now=time.time() - 100)
        decision = self.verify(token)
        self.assertFalse(decision.allowed)
        self.assertIn("expired", decision.reasons[0])

    def test_wrong_presenter_cannot_mint(self):
        with self.assertRaises(ProviderError):
            self.present(subject=self.parent)


class TestAttestedMode(ProviderBase):
    def test_attested_minimal_disclosure(self):
        token = self.present(attestor=self.attestor)
        self.assertNotIn("chain", token)
        blob = json.dumps(token)
        self.assertNotIn(self.td.name, blob)     # no workspace path
        self.assertNotIn("read_paths", blob)     # no path grants
        decision = self.verify(token)
        self.assertTrue(decision.allowed, decision.reasons)

    def test_untrusted_attestor_rejected(self):
        token = self.present(attestor=Identity.generate())
        decision = self.verify(token)
        self.assertFalse(decision.allowed)
        self.assertIn("attestor", decision.reasons[0])

    def test_attested_ttl_cap(self):
        with self.assertRaises(ProviderError):
            self.present(attestor=self.attestor, ttl_seconds=3600)

    def test_attested_revocation_via_registry(self):
        self.child.revoke(by=self.parent)
        # Attestor signed before seeing revocation; provider's own
        # registry copy still catches the leaf mandate id.
        token = self.present(attestor=self.attestor)
        decision = self.verify(token)
        self.assertFalse(decision.allowed)
        self.assertIn("revoked", decision.reasons[0])


class TestReputation(ProviderBase):
    def test_reputation_floor(self):
        verifier = ProviderVerifier(
            provider_id="provider-1", provider_host=HOST,
            trusted_roots=[self.owner.public_key_hex],
            registry=self.registry,
            reputation=lambda subject, root: 0.2,
            min_reputation=0.5)
        decision = verifier.verify(self.present(), action=ACTION,
                                   body=BODY)
        self.assertFalse(decision.allowed)
        self.assertIn("reputation", decision.reasons[0])


class TestFakeProviderServer(ProviderBase):
    def _post(self, port, path, token=None, body=BODY):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["X-Mandgrid-Presentation"] = \
                encode_presentation(token)
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        payload = json.loads(resp.read())
        conn.close()
        return resp.status, payload

    def test_http_round_trip(self):
        with FakeProviderServer(self.verifier) as server:
            status, payload = self._post(
                server.port, "/v1/orders", self.present())
            self.assertEqual(status, 200, payload)
            self.assertTrue(payload["decision"]["allowed"])
            # No presentation -> 401; replay -> 403.
            status, _ = self._post(server.port, "/v1/orders")
            self.assertEqual(status, 401)
            token = self.present()
            self.assertEqual(
                self._post(server.port, "/v1/orders", token)[0], 200)
            self.assertEqual(
                self._post(server.port, "/v1/orders", token)[0], 403)
            # MCP tool in scope passes; out of scope cannot present.
            mcp_action = {"kind": "mcp", "server": "shop",
                          "tool": "search"}
            token = self.present(action=mcp_action, body=b"{}")
            status, payload = self._post(
                server.port, "/v1/mcp/shop/search", token, body=b"{}")
            self.assertEqual(status, 200, payload)

    def test_encode_decode_round_trip(self):
        token = self.present()
        self.assertEqual(decode_presentation(
            encode_presentation(token)), token)


class TestLatency(ProviderBase):
    def test_verification_latency(self):
        # Fresh verifier per sample would re-verify the chain each
        # time; the steady state (cached chain) is the provider's
        # per-request cost. Measure both, assert generous bounds.
        cold, warm = [], []
        for i in range(7):
            verifier = ProviderVerifier(
                provider_id="provider-1", provider_host=HOST,
                trusted_roots=[self.owner.public_key_hex],
                trusted_attestors=[self.attestor.public_key_hex],
                registry=self.registry)
            token = self.present()
            t0 = time.perf_counter()
            verifier.verify(token, action=ACTION, body=BODY)
            cold.append((time.perf_counter() - t0) * 1000)
            token = self.present()
            t0 = time.perf_counter()
            verifier.verify(token, action=ACTION, body=BODY)
            warm.append((time.perf_counter() - t0) * 1000)
        attested = []
        for _ in range(7):
            token = self.present(attestor=self.attestor)
            t0 = time.perf_counter()
            self.verifier.verify(token, action=ACTION, body=BODY)
            attested.append((time.perf_counter() - t0) * 1000)
        print(f"\nprovider verify ms median: chain-cold "
              f"{statistics.median(cold):.1f}, chain-warm "
              f"{statistics.median(warm):.1f}, attested "
              f"{statistics.median(attested):.1f}")
        self.assertLess(statistics.median(cold), 200)
        self.assertLess(statistics.median(warm), 100)
        self.assertLess(statistics.median(attested), 100)


if __name__ == "__main__":
    unittest.main()
