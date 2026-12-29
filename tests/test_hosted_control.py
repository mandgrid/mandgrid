"""Hosted control plane: signup -> card -> session -> cap -> churn.

Iteration 30: the billing facts PRICING-EXPERIMENT.md needs
(signup/card/first-charge/churn timestamps) recorded server-side,
tenant state persisted across restart, API keys hashed + scoped +
revocable. Payment is still mock; identity is asserted, not
OAuth-verified (hosted/DEPLOY.md).
"""

import json
import tempfile
import unittest
from pathlib import Path

from mandgrid.hosted import HostedClient, HostedError, HostedServer
from mandgrid.telemetry import evaluate_funnel
from tests.test_hosted import make_workspace


class ControlPlaneTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.spec = make_workspace(root / "project")
        self.state = root / "state.json"
        self.server = HostedServer(state_path=str(self.state)).start()
        self.addCleanup(self.server.stop)

    def _signup(self, subject="octocat"):
        client = HostedClient(self.server.url, "")
        result = client.signup(subject)
        return client, result

    def test_signup_requires_price_and_terms_acceptance(self):
        client = HostedClient(self.server.url, "")
        with self.assertRaises(HostedError) as ctx:
            client._request("POST", "/v1/signup", {
                "identity_provider": "local",
                "identity_subject": "x", "accept_terms": True})
        self.assertEqual(ctx.exception.code, "price_not_accepted")
        self.assertIn("$0.35", ctx.exception.message)

    def test_e2e_signup_card_session_cap_resume_churn(self):
        client, signup = self._signup()
        self.assertTrue(signup["card_required"])
        self.assertFalse(signup["identity_verified"])
        billing = signup["billing"]
        self.assertIsNotNone(billing["signed_up_at"])
        self.assertFalse(billing["card_registered"])

        # Card gate: sessions refuse before a card is on file.
        with self.assertRaises(HostedError) as ctx:
            client.create_session(self.spec)
        self.assertEqual(ctx.exception.status, 402)
        self.assertEqual(ctx.exception.code, "card_required")

        # Card numbers never touch the API; provider tokens only.
        with self.assertRaises(HostedError):
            client.register_card("4242424242424242")
        snap = client.register_card("mock_pm_1")["billing"]
        self.assertTrue(snap["card_registered"])
        self.assertIsNotNone(snap["card_registered_at"])

        created = client.create_session(self.spec)
        sid = created["session_id"]
        out = client.exec(sid, ["echo", "hosted-e2e"])
        self.assertIn("hosted-e2e", out["stdout"])
        usage = client.usage()["billing"]
        self.assertEqual(usage["due_usd"], 0.0)  # inside free credit
        self.assertLess(usage["free_credit_remaining_usd"], 30.0)
        client.close_session(sid)

        # Cap stop -> raise -> resume, on a fresh session.
        acct = self.server._accounts[signup["tenant_id"]]
        acct.free_credit_usd = 0.0  # exhaust credit for the cap path
        created = client.create_session(self.spec)
        sid = created["session_id"]
        try:
            first = client.exec(sid, ["echo", "one"])
            self.assertGreater(first["billing"]["due_usd"], 0.0)
            client.set_budget(first["billing"]["due_usd"])  # at cap
            with self.assertRaises(HostedError) as ctx:
                client.exec(sid, ["echo", "two"])
            self.assertEqual(ctx.exception.code, "budget_exceeded")
            # Mock settlement: due -> paid, first charge recorded,
            # execution resumes under the same cap.
            snap = client.collect_mock()["billing"]
            self.assertGreater(snap["paid_usd"], 0.0)
            self.assertIsNotNone(snap["first_charge_at"])
            self.assertEqual(snap["due_usd"], 0.0)
            self.assertIn("two",
                          client.exec(sid, ["echo", "two"])["stdout"])
        finally:
            client.close_session(sid)

        # Churn: timestamped, sessions refuse, card re-register resumes.
        snap = client.churn()["billing"]
        self.assertTrue(snap["churned"])
        self.assertIsNotNone(snap["churned_at"])
        with self.assertRaises(HostedError) as ctx:
            client.create_session(self.spec)
        self.assertEqual(ctx.exception.code, "account_churned")
        client.register_card("mock_pm_2")
        created = client.create_session(self.spec)
        client.close_session(created["session_id"])

        # Funnel facts feed the pre-registered decision rule.
        counts = self.server.funnel_counts()
        self.assertEqual(counts, {"hosted_signup": 1,
                                  "card_registered": 1,
                                  "first_charge": 1, "churned": 0})
        verdict = evaluate_funnel({"first_run": 50, **counts})
        self.assertEqual(verdict["verdict"],
                         "inconclusive_distribution")

    def test_duplicate_identity_and_scoped_keys(self):
        client, _ = self._signup()
        with self.assertRaises(HostedError) as ctx:
            self._signup()
        self.assertEqual(ctx.exception.status, 409)

        client.register_card("mock_pm_1")
        usage_key = client.create_api_key(["usage"])
        scoped = HostedClient(self.server.url, usage_key["api_key"])
        self.assertIn("billing", scoped.usage())
        with self.assertRaises(HostedError) as ctx:
            scoped.create_session(self.spec)
        self.assertEqual(ctx.exception.code, "insufficient_scope")
        with self.assertRaises(HostedError) as ctx:
            scoped.set_budget(10.0)
        self.assertEqual(ctx.exception.code, "insufficient_scope")

        client.revoke_api_key(usage_key["key_id"])
        with self.assertRaises(HostedError) as ctx:
            scoped.usage()
        self.assertEqual(ctx.exception.status, 401)

    def test_state_persists_across_restart_keys_hashed(self):
        client, signup = self._signup()
        client.register_card("mock_pm_1")
        created = client.create_session(self.spec)
        client.exec(created["session_id"], ["echo", "persist"])
        client.close_session(created["session_id"])
        api_key = client.token

        raw = self.state.read_text()
        self.assertNotIn(api_key, raw)  # hash only, never the key
        self.assertEqual(oct(self.state.stat().st_mode)[-3:], "600")
        events = json.loads(raw)["accounts"][0]["events"]
        self.assertEqual([e["kind"] for e in events],
                         ["signed_up", "card_registered"])

        self.server.stop()
        self.server = HostedServer(
            state_path=str(self.state)).start()
        self.addCleanup(self.server.stop)
        client2 = HostedClient(self.server.url, api_key)
        billing = client2.usage()["billing"]
        self.assertEqual(billing["tenant_id"], signup["tenant_id"])
        self.assertTrue(billing["card_registered"])
        self.assertLess(billing["free_credit_remaining_usd"], 30.0)
        created = client2.create_session(self.spec)
        out = client2.exec(created["session_id"], ["echo", "back"])
        self.assertIn("back", out["stdout"])
        client2.close_session(created["session_id"])


if __name__ == "__main__":
    unittest.main()
