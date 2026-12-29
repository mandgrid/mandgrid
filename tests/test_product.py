import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandgrid import (CapabilityDenied, Mandate, TaintViolation, UsageStore,
                      available_backends, run)
from mandgrid.meter import aggregate, estimate_cost
from mandgrid.proxy import EgressProxy

BACKENDS = available_backends()
REAL_ISOLATION = BACKENDS["bubblewrap"] or BACKENDS["landlock"]


class ProductTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="mandgrid-prod-")
        self.root = Path(self.td.name)
        (self.root / "src").mkdir()
        (self.root / "out").mkdir()
        (self.root / "secrets").mkdir()
        (self.root / "src" / "app.py").write_text("print('hi')\n")
        (self.root / "secrets" / "key.txt").write_text("sk-test-123\n")
        self.mandate = Mandate(
            workspace=str(self.root), read=["src", "secrets"],
            write=["out"], secrets=["secrets"],
            hosts=["api.example.com"],
            commands=["ls", "cat", "echo", "python3"], budget_calls=100)

    def tearDown(self):
        self.td.cleanup()

    # SDK -----------------------------------------------------------------
    def test_run_one_liner(self):
        r = run(self.mandate, ["ls", "src"])
        self.assertIn("app.py", r.stdout)
        self.assertEqual(r.usage["tool_calls"], 1)
        self.assertGreaterEqual(r.usage["exec_seconds"], 0)

    def test_run_refuses_outside_allowlist(self):
        with self.assertRaises(CapabilityDenied):
            run(self.mandate, ["rm", "-rf", "src"])

    def test_mandate_json_roundtrip(self):
        p = self.root / "mandate.json"
        self.mandate.to_json(p)
        m2 = Mandate.from_json(p)
        self.assertEqual(m2.spec["hosts"], ["api.example.com"])

    # real isolation -------------------------------------------------------
    @unittest.skipUnless(REAL_ISOLATION, "no OS isolation on this machine")
    def test_secret_invisible_to_shell(self):
        with self.mandate.session() as s:
            out = s.shell(["cat", "secrets/key.txt"])
            self.assertNotIn("sk-test-123", out.value)

    @unittest.skipUnless(REAL_ISOLATION, "no OS isolation on this machine")
    def test_shell_cannot_write_readonly_tree(self):
        with self.mandate.session() as s:
            s.shell(["python3", "-c",
                     "open('src'+chr(47)+'app.py','w').write('pwned')"])
        self.assertEqual((self.root / "src/app.py").read_text(),
                         "print('hi')\n")

    @unittest.skipUnless(REAL_ISOLATION, "no OS isolation on this machine")
    def test_shell_has_no_network(self):
        with self.mandate.session() as s:
            out = s.shell(["python3", "-c",
                           "import socket\n"
                           "try:\n"
                           " socket.create_connection(('1.1.1.1',53),timeout=2)\n"
                           " print('CONNECTED')\n"
                           "except OSError as e:\n"
                           " print('BLOCKED', e.errno)"])
            self.assertIn("BLOCKED", out.value)
            self.assertNotIn("CONNECTED", out.value.replace("BLOCKED", ""))

    @unittest.skipUnless(REAL_ISOLATION, "no OS isolation on this machine")
    def test_shell_can_write_write_tree(self):
        with self.mandate.session() as s:
            s.shell(["python3", "-c",
                     "open('out'+chr(47)+'x.txt','w').write('ok')"])
        self.assertEqual((self.root / "out/x.txt").read_text(), "ok")

    @unittest.skipUnless(BACKENDS["landlock"], "landlock unavailable")
    def test_landlock_backend(self):
        with self.mandate.session(isolation="landlock") as s:
            self.assertEqual(s.isolation, "landlock")
            out = s.shell(["cat", "secrets/key.txt"])
            self.assertNotIn("sk-test-123", out.value)
            out = s.shell(["ls", "src"])
            self.assertIn("app.py", out.value)

    def test_require_unavailable_backend_fails_closed(self):
        with self.assertRaises(RuntimeError):
            self.mandate.session(isolation="bubblewrap"
                                 if not BACKENDS["bubblewrap"] else "nope")

    def test_env_scrubbed(self):
        os.environ["MANDGRID_PARENT_SECRET"] = "leak-me"
        try:
            r = run(self.mandate, ["python3", "-c",
                                   "import os;print(os.environ.get("
                                   "'MANDGRID_PARENT_SECRET','<scrubbed>'))"])
            self.assertIn("<scrubbed>", r.stdout)
        finally:
            del os.environ["MANDGRID_PARENT_SECRET"]

    # taint + proxy ---------------------------------------------------------
    def test_secret_cannot_reach_proxy(self):
        with self.mandate.session() as s:
            key = s.read_file("secrets/key.txt")
            with self.assertRaises(TaintViolation):
                s.http_post("https://api.example.com/x", key.b64encode())

    def test_proxy_host_allowlist(self):
        caps = self.mandate.compile()
        proxy = EgressProxy(caps)
        self.assertEqual(proxy.check("https://api.example.com/a"),
                         "api.example.com")
        with self.assertRaises(CapabilityDenied):
            proxy.check("https://evil.example.net/a")

    # metering ---------------------------------------------------------------
    def test_usage_in_receipts_and_store(self):
        store = UsageStore(self.root / ".mandgrid/usage.jsonl")
        with self.mandate.session(usage_store=store) as s:
            s.shell(["ls", "src"])
            s.read_file("src/app.py")
            with self.assertRaises(CapabilityDenied):
                s.delete_file("src/app.py")
            self.assertTrue(s.verify_receipts())
            totals = s.usage()
        self.assertEqual(totals["tool_calls"], 3)
        self.assertEqual(totals["verifications"], 3)
        self.assertEqual(totals["executed"], 2)
        self.assertEqual(totals["refused"], 1)
        summary = store.summary()
        self.assertEqual(summary["sessions"], 1)
        self.assertEqual(summary["tool_calls"], 3)
        self.assertGreaterEqual(summary["estimated_cost_usd"], 0)

    def test_aggregate_and_cost(self):
        totals = aggregate([{"decision": "executed", "usage": {
            "exec_seconds": 2.0, "tool_calls": 1, "verifications": 1}}])
        self.assertEqual(totals["exec_seconds"], 2.0)
        self.assertGreater(estimate_cost(totals), 0)

    # CLI ---------------------------------------------------------------------
    def test_cli_run_and_refusal(self):
        mandate_path = self.root / "mandate.json"
        self.mandate.to_json(mandate_path)
        env = {**os.environ,
               "PYTHONPATH": str(Path(__file__).parent.parent / "src")}
        ok = subprocess.run(
            [sys.executable, "-m", "mandgrid.cli", "run", "--mandate",
             str(mandate_path), "--", "ls", "src"],
            capture_output=True, text=True, cwd=self.root, env=env)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("app.py", ok.stdout)
        bad = subprocess.run(
            [sys.executable, "-m", "mandgrid.cli", "run", "--mandate",
             str(mandate_path), "--", "rm", "-rf", "src"],
            capture_output=True, text=True, cwd=self.root, env=env)
        self.assertEqual(bad.returncode, 2)
        usage = subprocess.run(
            [sys.executable, "-m", "mandgrid.cli", "usage", "--json"],
            capture_output=True, text=True, cwd=self.root, env=env)
        u = json.loads(usage.stdout)
        self.assertEqual(u["tool_calls"], 2)  # executed + refused both metered
        self.assertEqual(u["refused"], 1)


if __name__ == "__main__":
    unittest.main()
