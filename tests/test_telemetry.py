"""Pricing-experiment instrumentation: consent, privacy, verdicts."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid.telemetry import (  # noqa: E402
    TelemetryStore, evaluate_funnel, hosted_funnel_counts,
    validate_event, agent_kind, bucket,
    HOSTED_RATE_PER_AGENT_HOUR_USD, FREE_CREDIT_USD,
    PROVIDER_VERIFICATION_USD)


class TestConsentAndPrivacy(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.store = TelemetryStore(Path(self.td.name) / ".mandgrid")

    def tearDown(self):
        self.td.cleanup()

    def test_off_by_default_records_nothing(self):
        self.assertFalse(self.store.consented())
        self.assertFalse(self.store.record("demo_completed"))
        self.assertEqual(self.store.events(), [])
        self.assertFalse(self.store.events_path.exists())

    def test_opt_in_records_allowlisted_event_only(self):
        self.store.enable()
        self.assertTrue(self.store.record(
            "first_run", backend="bubblewrap",
            command0="/home/someone/.local/bin/claude",
            sessions=3, exec_hours=0.5))
        (ev,) = self.store.events()
        self.assertEqual(ev["agent_kind"], "claude")
        self.assertEqual(ev["sessions_bucket"], "2-5")
        self.assertEqual(len(ev["day"]), 10)
        blob = json.dumps(ev)
        self.assertNotIn("someone", blob)
        self.assertNotIn("/home", blob)

    def test_kill_switch_overrides_consent(self):
        self.store.enable()
        with mock.patch.dict(os.environ, {"MANDGRID_TELEMETRY": "0"}):
            self.assertFalse(self.store.consented())
            self.assertFalse(self.store.record("demo_completed"))

    def test_opt_out_deletes_id_and_events(self):
        self.store.enable()
        self.store.record("demo_completed")
        self.store.disable()
        self.assertFalse(self.store.consented())
        self.assertEqual(self.store.events(), [])
        self.assertFalse(self.store.consent_path.exists())

    def test_validate_rejects_pii_shaped_fields(self):
        base = {"event": "demo_completed", "day": "2026-12-28"}
        for bad in ({"path": "/home/x"}, {"host": "api.example.com"},
                    {"command": "claude --secret"},
                    {"workspace": "my-repo"}, {"user": "alice"}):
            with self.assertRaises(ValueError):
                validate_event({**base, **bad})
        with self.assertRaises(ValueError):  # timestamp not coarsened
            validate_event({"event": "demo_completed",
                            "day": "2026-12-28T22:00:00"})
        with self.assertRaises(ValueError):  # unknown event
            validate_event({"event": "keystrokes",
                            "day": "2026-12-28"})

    def test_agent_kind_and_bucket_are_coarse(self):
        self.assertEqual(agent_kind("/usr/bin/codex"), "codex")
        self.assertEqual(agent_kind("my-private-agent"), "other")
        self.assertEqual(agent_kind(None), "none")
        self.assertEqual(bucket(0), "0")
        self.assertEqual(bucket(1000), "100+")


class TestPriceConsistency(unittest.TestCase):
    def test_price_hypothesis_cannot_drift(self):
        from mandgrid import cli, hosted, provider
        self.assertEqual(cli.HOSTED_RATE_PER_AGENT_HOUR,
                         HOSTED_RATE_PER_AGENT_HOUR_USD)
        self.assertEqual(cli.FREE_CREDIT_USD, FREE_CREDIT_USD)
        self.assertEqual(hosted.RATE_PER_AGENT_HOUR_USD,
                         HOSTED_RATE_PER_AGENT_HOUR_USD)
        self.assertEqual(hosted.FREE_CREDIT_USD, FREE_CREDIT_USD)
        self.assertEqual(provider.VERIFICATION_PRICE_USD,
                         PROVIDER_VERIFICATION_USD)
        self.assertEqual(HOSTED_RATE_PER_AGENT_HOUR_USD, 0.35)
        self.assertEqual(PROVIDER_VERIFICATION_USD, 0.005)

    def test_login_shows_price_before_apply_not_waitlist(self):
        import contextlib
        import io
        from mandgrid.cli import main
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as td, \
                mock.patch.dict(os.environ, {"HOME": td}), \
                contextlib.redirect_stdout(out):
            self.assertEqual(main(["login"]), 0)
        text = out.getvalue()
        self.assertIn("not live yet", text)
        self.assertIn("$0.35/agent-hour", text)
        self.assertIn("card is required at signup", text)
        self.assertNotIn("waitlist", text.lower())


class TestFunnelVerdict(unittest.TestCase):
    def test_small_sample_is_distribution_not_no_wtp(self):
        v = evaluate_funnel({"first_run": 40, "hosted_signup": 0})
        self.assertEqual(v["verdict"], "inconclusive_distribution")

    def test_kill_when_activated_users_wont_register_card(self):
        v = evaluate_funnel({"first_run": 500, "hosted_signup": 3,
                             "card_registered": 0})
        self.assertEqual(v["verdict"], "kill_or_pivot")

    def test_kill_on_pre_charge_churn(self):
        v = evaluate_funnel({"first_run": 200, "hosted_signup": 20,
                             "card_registered": 12, "churned": 8})
        self.assertEqual(v["verdict"], "kill_or_pivot")

    def test_go(self):
        v = evaluate_funnel({"demo_completed": 400, "first_run": 200,
                             "hosted_signup": 16,
                             "card_registered": 12})
        self.assertEqual(v["verdict"], "go")
        self.assertEqual(v["metrics"]["demo_to_run"], 0.5)

    def test_extend_between(self):
        v = evaluate_funnel({"first_run": 200, "hosted_signup": 6,
                             "card_registered": 3})
        self.assertEqual(v["verdict"], "extend")

    def test_hosted_counts_from_billing_records(self):
        counts = hosted_funnel_counts([
            {"signed_up": True, "card_registered": True,
             "paid_usd": 1.2, "churned": False},
            {"signed_up": True, "card_registered": False,
             "paid_usd": 0, "churned": True},
            {"signed_up": False}])
        self.assertEqual(counts, {"hosted_signup": 2,
                                  "card_registered": 1,
                                  "first_charge": 1, "churned": 1})


if __name__ == "__main__":
    unittest.main()
