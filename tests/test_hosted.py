"""Hosted prototype: one-flag migration, identical mandate/receipt
formats, free credit + budget cap, tenant isolation.

The contract under test (UX-DESIGN 3.6, PLATFORM stage 2):
local -> hosted changes only where execution happens. The
mandate dict and receipt dicts are the same shapes, secrets are
never uploaded, the free tier is production semantics in small
quantity, and the budget cap stops execution before the bill.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from mandgrid.hosted import (BillingAccount, HostedClient, HostedError,
                             HostedServer, collect_workspace_files)
from mandgrid.sdk import Mandate

SECRET = "deploy-key-0123456789abcdef"


def make_workspace(root: Path) -> dict:
    (root / "src").mkdir(parents=True)
    (root / "out").mkdir()
    (root / "secrets").mkdir()
    (root / "src" / "hello.txt").write_text("hello hosted\n")
    (root / "secrets" / "deploy_key.txt").write_text(SECRET + "\n")
    return {
        "workspace": str(root),
        "read_paths": ["."],
        "write_paths": ["out"],
        "secret_paths": ["secrets"],
        "hosts": ["api.example.com"],
        "commands": {"ls": {}, "cat": {}, "echo": {}},
        "ttl_seconds": 3600,
        "budget_calls": 100,
        "env": {},
        "agent_config": [],
        "protected_paths": [],
    }


class HostedPrototypeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "project"
        self.spec = make_workspace(self.ws)
        self.server = HostedServer(tenants={
            "token-a": {"tenant_id": "tenant-a"},
            "token-b": {"tenant_id": "tenant-b"},
            "token-poor": {"tenant_id": "tenant-poor",
                           "free_credit_usd": 0.0,
                           "budget_cap_usd": 0.000001},
        }).start()
        self.addCleanup(self.server.stop)
        self.client = HostedClient(self.server.url, "token-a")

    def test_one_flag_run_same_mandate_same_receipts(self):
        # Local reference run.
        with Mandate.from_dict(self.spec).session() as s:
            local_out = s.shell(["echo", "hello"]).value
            local_receipt = s.receipts[-1]

        result = self.client.run(self.spec, ["echo", "hello"])
        self.assertEqual(result["stdout"], local_out)
        # Mandate identity: identical except workspace location.
        hosted_mandate = dict(result["mandate"])
        hosted_mandate["workspace"] = self.spec["workspace"]
        self.assertEqual(hosted_mandate, self.spec)
        # Receipt identity: same keys, same tool/decision shape.
        hosted_receipt = result["receipt"]
        self.assertEqual(set(hosted_receipt), set(local_receipt))
        self.assertEqual(hosted_receipt["tool"], "shell")
        self.assertEqual(hosted_receipt["decision"], "executed")
        self.assertEqual(set(hosted_receipt["usage"]),
                         {"exec_seconds", "tool_calls", "verifications"})
        # Free credit covers it; billing is mock, never real.
        billing = result["billing"]
        self.assertEqual(billing["payment_mode"], "mock")
        self.assertEqual(billing["due_usd"], 0.0)
        self.assertLess(billing["free_credit_remaining_usd"], 30.0)
        self.assertGreater(billing["free_credit_remaining_usd"], 29.0)
        self.assertEqual(billing["budget_cap_usd"], 50.0)

    def test_secrets_never_uploaded(self):
        files = collect_workspace_files(self.spec)
        self.assertIn("src/hello.txt", files)
        self.assertFalse(any("secrets" in rel for rel in files),
                         files.keys())
        # Hosted session cannot read what was never sent.
        created = self.client.create_session(self.spec)
        sid = created["session_id"]
        try:
            out = self.client.exec(sid, ["ls", "."])["stdout"]
            self.assertNotIn("deploy_key", out)
            # cat runs (allowlisted) but the file does not exist
            # server-side: nonzero exit, no secret anywhere.
            attempt = self.client.exec(
                sid, ["cat", "secrets/deploy_key.txt"])
            self.assertNotEqual(attempt["returncode"], 0)
            self.assertNotIn(SECRET, json.dumps(attempt))
            receipts = self.client.receipts(sid)
            self.assertTrue(receipts["receipts_ok"])
            self.assertNotIn(SECRET, json.dumps(receipts))
        finally:
            self.client.close_session(sid)

    def test_capability_denial_is_receipted(self):
        created = self.client.create_session(self.spec)
        sid = created["session_id"]
        try:
            with self.assertRaises(HostedError) as ctx:
                self.client.exec(sid, ["rm", "-rf", "src"])
            self.assertEqual(ctx.exception.status, 403)
            self.assertEqual(ctx.exception.code, "capability_denied")
            self.assertEqual(ctx.exception.payload["receipt"]["decision"],
                             "refused")
        finally:
            self.client.close_session(sid)

    def test_budget_cap_stops_execution(self):
        poor = HostedClient(self.server.url, "token-poor")
        created = poor.create_session(self.spec)
        sid = created["session_id"]
        try:
            # First exec runs and overshoots the tiny cap by its
            # own duration; the next is refused *before* running.
            first = poor.exec(sid, ["echo", "one"])
            self.assertGreater(first["billing"]["due_usd"], 0.000001)
            with self.assertRaises(HostedError) as ctx:
                poor.exec(sid, ["echo", "two"])
            self.assertEqual(ctx.exception.status, 402)
            self.assertEqual(ctx.exception.code, "budget_exceeded")
            # Raising the cap (the user's explicit choice) unblocks.
            poor.set_budget(10.0)
            self.assertIn("two", poor.exec(sid, ["echo", "two"])["stdout"])
        finally:
            poor.close_session(sid)

    def test_tenant_isolation_and_auth(self):
        created = self.client.create_session(self.spec)
        sid = created["session_id"]
        try:
            other = HostedClient(self.server.url, "token-b")
            with self.assertRaises(HostedError) as ctx:
                other.receipts(sid)
            self.assertEqual(ctx.exception.status, 404)
            with self.assertRaises(HostedError) as ctx:
                other.exec(sid, ["echo", "x"])
            self.assertEqual(ctx.exception.status, 404)
            anon = HostedClient(self.server.url, "wrong-token")
            with self.assertRaises(HostedError) as ctx:
                anon.usage()
            self.assertEqual(ctx.exception.status, 401)
        finally:
            self.client.close_session(sid)

    def test_region_mismatch_is_explicit(self):
        with self.assertRaises(HostedError) as ctx:
            self.client.create_session(self.spec, region="eu-west-1")
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(ctx.exception.code, "region_unavailable")

    def test_sync_path_escape_rejected(self):
        with self.assertRaises(HostedError) as ctx:
            self.client.create_session(
                self.spec, files={"../escape.txt": "aGk="})
        self.assertEqual(ctx.exception.status, 400)

    def test_cli_hosted_flag_and_usage(self):
        from mandgrid.cli import main
        mandate_file = Path(self.tmp.name) / "mandate.json"
        mandate_file.write_text(json.dumps(self.spec))
        env = {"MANDGRID_HOSTED_URL": self.server.url,
               "MANDGRID_API_KEY": "token-a"}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env), \
                redirect_stdout(out), redirect_stderr(err):
            rc = main(["run", "--hosted", "--mandate",
                       str(mandate_file), "--no-tty", "--",
                       "echo", "via-cli"])
        self.assertEqual(rc, 0, err.getvalue())
        self.assertIn("via-cli", out.getvalue())
        self.assertIn("hosted (local-1)", err.getvalue())
        self.assertIn("free credit remaining", err.getvalue())
        self.assertIn("mock billing", err.getvalue())

        out = io.StringIO()
        with mock.patch.dict(os.environ, env), redirect_stdout(out):
            rc = main(["usage", "--hosted"])
        self.assertEqual(rc, 0)
        self.assertIn("Free credit:", out.getvalue())
        self.assertIn("budget cap $50.00/mo", out.getvalue())


class BillingAccountTest(unittest.TestCase):
    def test_free_credit_then_due_then_cap(self):
        acct = BillingAccount("t", free_credit_usd=30.0,
                              budget_cap_usd=50.0)
        # 100 agent-hours at $0.35 = $35 gross, $30 credit, $5 due.
        snap = acct.charge(100 * 3600)
        self.assertEqual(snap["gross_usd"], 35.0)
        self.assertEqual(snap["free_credit_remaining_usd"], 0.0)
        self.assertEqual(snap["due_usd"], 5.0)
        self.assertEqual(snap["budget_remaining_usd"], 45.0)
        self.assertFalse(acct.budget_exhausted())
        # +200h = $70 more gross -> due $75 >= cap $50.
        acct.charge(200 * 3600)
        self.assertTrue(acct.budget_exhausted())

    def test_period_rollover_resets_credit(self):
        acct = BillingAccount("t")
        jan = 1767225600.0   # 2026-01-01 UTC
        feb = 1769904000.0   # 2026-02-01 UTC
        acct.charge(100 * 3600, now=jan)
        snap = acct.snapshot(now=feb)
        self.assertEqual(snap["period"], "2026-02")
        self.assertEqual(snap["free_credit_remaining_usd"], 30.0)
        self.assertEqual(snap["due_usd"], 0.0)


if __name__ == "__main__":
    unittest.main()
