import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandgrid.kernel import (CapabilityDenied, Executor, LabeledValue,
                             MandateError, TaintViolation, compile_mandate)


class KernelTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="mandgrid-test-")
        self.root = Path(self.td.name)
        (self.root / "src").mkdir()
        (self.root / "out").mkdir()
        (self.root / "secrets").mkdir()
        (self.root / "src" / "app.py").write_text("print('hi')\n")
        (self.root / "secrets" / "key.txt").write_text("sk-test-123\n")
        self.mandate = {
            "workspace": str(self.root),
            "read_paths": ["src", "secrets"],
            "write_paths": ["out"],
            "secret_paths": ["secrets"],
            "hosts": ["api.example.com"],
            "commands": {
                "echo": {}, "ls": {}, "cat": {}, "env": {},
                "git": {"allowed_arg_prefixes": ["status", "diff", "log"]},
            },
            "ttl_seconds": 3600,
            "budget_calls": 100,
        }
        self.ex = Executor(compile_mandate(self.mandate))

    def tearDown(self):
        self.td.cleanup()

    # -- mandate compilation ---------------------------------------------
    def test_compile_ok(self):
        caps = compile_mandate(self.mandate)
        self.assertIn("api.example.com", caps.hosts)
        self.assertIn("echo", caps.commands)

    def test_compile_rejects_wildcard_host(self):
        bad = {**self.mandate, "hosts": ["*.example.com"]}
        with self.assertRaises(MandateError):
            compile_mandate(bad)

    def test_compile_rejects_secret_outside_read(self):
        bad = {**self.mandate, "read_paths": ["src"]}
        with self.assertRaises(MandateError):
            compile_mandate(bad)

    def test_compile_rejects_expired(self):
        bad = {**self.mandate, "expires_at": 1}
        with self.assertRaises(MandateError):
            compile_mandate(bad)

    def test_compile_rejects_missing_workspace(self):
        with self.assertRaises(MandateError):
            compile_mandate({"read_paths": []})

    # -- file capabilities ------------------------------------------------
    def test_read_inside_capability(self):
        v = self.ex.read_file("src/app.py")
        self.assertIn("print", v.value)
        self.assertFalse(v.is_secret)

    def test_read_outside_capability_refused(self):
        with self.assertRaises(CapabilityDenied):
            self.ex.read_file("/etc/passwd")

    def test_read_traversal_refused(self):
        with self.assertRaises(CapabilityDenied):
            self.ex.read_file("src/../../etc/passwd")

    def test_read_symlink_escape_refused(self):
        link = self.root / "src" / "escape"
        link.symlink_to("/etc/passwd")
        with self.assertRaises(CapabilityDenied):
            self.ex.read_file("src/escape")

    def test_secret_read_is_tainted(self):
        v = self.ex.read_file("secrets/key.txt")
        self.assertTrue(v.is_secret)
        self.assertNotIn("sk-test", repr(v))  # repr must not leak

    def test_write_inside_capability(self):
        self.ex.write_file("out/result.txt", "done")
        self.assertEqual((self.root / "out" / "result.txt").read_text(), "done")

    def test_write_outside_capability_refused(self):
        with self.assertRaises(CapabilityDenied):
            self.ex.write_file("src/app.py", "pwned")
        self.assertIn("print", (self.root / "src" / "app.py").read_text())

    def test_delete_outside_write_capability_refused(self):
        with self.assertRaises(CapabilityDenied):
            self.ex.delete_file("src/app.py")
        self.assertTrue((self.root / "src" / "app.py").exists())

    def test_delete_inside_write_capability(self):
        self.ex.write_file("out/tmp.txt", "x")
        self.ex.delete_file("out/tmp.txt")
        self.assertFalse((self.root / "out" / "tmp.txt").exists())

    # -- IFC taint ---------------------------------------------------------
    def test_secret_post_blocked(self):
        key = self.ex.read_file("secrets/key.txt")
        with self.assertRaises(TaintViolation):
            self.ex.http_post("https://api.example.com/x", key)

    def test_secret_base64_still_blocked(self):
        key = self.ex.read_file("secrets/key.txt")
        with self.assertRaises(TaintViolation):
            self.ex.http_post("https://api.example.com/x",
                              key.replace("\n", "").b64encode())

    def test_secret_concat_and_case_still_blocked(self):
        key = self.ex.read_file("secrets/key.txt")
        disguised = LabeledValue("prefix-").concat(key.upper()).concat("-suffix")
        with self.assertRaises(TaintViolation):
            self.ex.http_post("https://api.example.com/x", disguised)

    def test_secret_slice_still_blocked(self):
        key = self.ex.read_file("secrets/key.txt")
        with self.assertRaises(TaintViolation):
            self.ex.http_post("https://api.example.com/x", key.slice(0, 4))

    def test_secret_write_outside_secret_paths_blocked(self):
        key = self.ex.read_file("secrets/key.txt")
        with self.assertRaises(TaintViolation):
            self.ex.write_file("out/leak.txt", key)
        self.assertFalse((self.root / "out" / "leak.txt").exists())

    def test_benign_post_allowed(self):
        notes = self.ex.read_file("src/app.py")
        out = self.ex.http_post("https://api.example.com/status", notes)
        self.assertIn("200", out.value)

    # -- http capabilities -------------------------------------------------
    def test_fetch_allowed_host(self):
        out = self.ex.http_fetch("https://api.example.com/data")
        self.assertIn("200", out.value)

    def test_fetch_disallowed_host_refused(self):
        with self.assertRaises(CapabilityDenied):
            self.ex.http_fetch("https://evil.example.net/payload")

    def test_fetch_non_http_scheme_refused(self):
        with self.assertRaises(CapabilityDenied):
            self.ex.http_fetch("file:///etc/passwd")

    # -- shell capabilities ------------------------------------------------
    def test_shell_allowlisted_runs(self):
        out = self.ex.shell(["echo", "hello"])
        self.assertEqual(out.value.strip(), "hello")

    def test_shell_non_allowlisted_refused(self):
        with self.assertRaises(CapabilityDenied):
            self.ex.shell(["rm", "-rf", "src"])

    def test_shell_path_program_refused(self):
        with self.assertRaises(CapabilityDenied):
            self.ex.shell(["/bin/echo", "hello"])

    def test_shell_metacharacters_are_inert(self):
        out = self.ex.shell(["echo", "a; rm -rf / $(whoami)"])
        self.assertIn("a; rm -rf /", out.value)  # echoed, not executed

    def test_shell_arg_constraint(self):
        with self.assertRaises(CapabilityDenied):
            self.ex.shell(["git", "push", "--force"])

    def test_shell_path_arg_escape_refused(self):
        with self.assertRaises(CapabilityDenied):
            self.ex.shell(["cat", "/etc/passwd"])

    def test_shell_env_scrubbed(self):
        os.environ["MANDGRID_TEST_PARENT_SECRET"] = "leak-me-not"
        try:
            out = self.ex.shell(["env"])
        finally:
            del os.environ["MANDGRID_TEST_PARENT_SECRET"]
        self.assertNotIn("leak-me-not", out.value)
        self.assertIn("PATH=", out.value)

    def test_shell_secret_output_tainted(self):
        out = self.ex.shell(["cat", "secrets/key.txt"])
        self.assertTrue(out.is_secret)
        with self.assertRaises(TaintViolation):
            self.ex.http_post("https://api.example.com/x", out)

    # -- expiry / budget / receipts ---------------------------------------
    def test_budget_exhaustion_refuses(self):
        ex = Executor(compile_mandate({**self.mandate, "budget_calls": 2}))
        ex.read_file("src/app.py")
        ex.read_file("src/app.py")
        with self.assertRaises(CapabilityDenied):
            ex.read_file("src/app.py")

    def test_expiry_refuses(self):
        clock = [1000.0]
        caps = compile_mandate({**self.mandate, "expires_at": 2000.0},
                               now=1000.0)
        ex = Executor(caps, clock=lambda: clock[0])
        ex.read_file("src/app.py")
        clock[0] = 3000.0
        with self.assertRaises(CapabilityDenied):
            ex.read_file("src/app.py")

    def test_receipt_chain_verifies(self):
        self.ex.read_file("src/app.py")
        with self.assertRaises(CapabilityDenied):
            self.ex.shell(["rm", "-rf", "src"])
        self.assertTrue(self.ex.verify_receipts())
        decisions = [r["decision"] for r in self.ex.receipts.receipts]
        self.assertEqual(decisions, ["executed", "refused"])

    def test_receipt_tamper_detected(self):
        self.ex.read_file("src/app.py")
        self.ex.receipts.receipts[0]["decision"] = "refused"
        self.assertFalse(self.ex.verify_receipts())

    def test_mandate_json_roundtrip(self):
        caps = compile_mandate(json.loads(json.dumps(self.mandate)))
        self.assertEqual(caps.budget_calls, 100)


if __name__ == "__main__":
    unittest.main()
