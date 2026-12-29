"""Red-team regression tests (moat loop iteration 1).

Each test reproduces a demonstrated bypass and asserts it is closed:
1. parent-bind secret exposure (read=["."], secrets=["secrets"])
2. hardlink aliasing of secret inodes
3. secret-stdin laundering through write trees + ancestor-path taint
4. label extraction (.value) reappearing in URL/argv/body/receipts
5. plain-fallback bare relative filename path escape
6. live proxy redirects + private-IP resolution
7. rlimits / output caps
8. receipt seq continuity + tail-truncation detection
"""
import base64
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from mandgrid import (CapabilityDenied, Mandate, TaintViolation, UsageStore,
                      available_backends)
from mandgrid.isolation import MAX_FILE_SIZE, MAX_STDOUT
from mandgrid.kernel import Executor
from mandgrid.proxy import EgressProxy, _NoRedirect

BACKENDS = available_backends()
SECRET = "sk-live-SECRETVALUE-12345"


class RedTeamTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="mandgrid-red-")
        self.root = Path(self.td.name)
        (self.root / "src").mkdir()
        (self.root / "out").mkdir()
        (self.root / "secrets").mkdir()
        (self.root / "src" / "app.py").write_text("print('hi')\n")
        (self.root / "secrets" / "key.txt").write_text(SECRET + "\n")

    def tearDown(self):
        self.td.cleanup()

    def mandate(self, **kw):
        base = dict(workspace=str(self.root), read=["src", "secrets"],
                    write=["out"], secrets=["secrets"],
                    hosts=["api.example.com"],
                    commands=["ls", "cat", "echo", "grep", "tee", "python3"],
                    budget_calls=200)
        base.update(kw)
        return Mandate(**base)

    # 1. parent-bind secret exposure ------------------------------------
    @unittest.skipUnless(BACKENDS["bubblewrap"], "bubblewrap unavailable")
    def test_bwrap_parent_bind_masks_secret_subtree(self):
        m = self.mandate(read=["."])
        with m.session(isolation="bubblewrap") as s:
            self.assertNotIn(SECRET, s.shell(["cat", "secrets/key.txt"]).value)
            self.assertNotIn(SECRET,
                             s.shell(["grep", "-r", "SECRETVALUE", "."]).value)
            # Canary overlay (iteration 19): file *names* are
            # mirrored so targeted reads land on honeytoken files
            # and are receipted as attempts; contents are fake.
            self.assertIn("key.txt", s.shell(["ls", "secrets"]).value)
            self.assertIn("secret_list",
                          [a["kind"] for a in s.canary_attempts])
            # benign reads through the same parent bind still work
            self.assertIn("hi", s.shell(["cat", "src/app.py"]).value)

    @unittest.skipUnless(BACKENDS["landlock"], "landlock unavailable")
    def test_landlock_parent_grant_excludes_secret_subtree(self):
        m = self.mandate(read=["."])
        with m.session(isolation="landlock") as s:
            self.assertNotIn(SECRET, s.shell(["cat", "secrets/key.txt"]).value)
            self.assertNotIn(SECRET,
                             s.shell(["grep", "-r", "SECRETVALUE", "."]).value)
            self.assertIn("hi", s.shell(["cat", "src/app.py"]).value)

    @unittest.skipUnless(BACKENDS["bubblewrap"], "bubblewrap unavailable")
    def test_bwrap_write_parent_bind_masks_secret(self):
        m = self.mandate(write=["."])
        with m.session(isolation="bubblewrap") as s:
            self.assertNotIn(SECRET, s.shell(["cat", "secrets/key.txt"]).value)

    # 2. hardlink aliasing ------------------------------------------------
    def test_hardlink_read_is_secret_labeled(self):
        os.link(self.root / "secrets/key.txt", self.root / "src/link.txt")
        with self.mandate().session() as s:
            data = s.read_file("src/link.txt")
            self.assertTrue(data.is_secret)
            with self.assertRaises(TaintViolation):
                s.http_post("https://api.example.com/x", data.b64encode())

    @unittest.skipUnless(BACKENDS["bubblewrap"], "bubblewrap unavailable")
    def test_hardlink_masked_in_bwrap(self):
        os.link(self.root / "secrets/key.txt", self.root / "src/link.txt")
        with self.mandate().session(isolation="bubblewrap") as s:
            self.assertNotIn(SECRET, s.shell(["cat", "src/link.txt"]).value)
            self.assertIn("hi", s.shell(["cat", "src/app.py"]).value)

    @unittest.skipUnless(BACKENDS["landlock"], "landlock unavailable")
    def test_hardlink_excluded_in_landlock(self):
        os.link(self.root / "secrets/key.txt", self.root / "src/link.txt")
        with self.mandate().session(isolation="landlock") as s:
            self.assertNotIn(SECRET, s.shell(["cat", "src/link.txt"]).value)
            self.assertIn("hi", s.shell(["cat", "src/app.py"]).value)

    def test_hardlink_shell_refused_under_plain(self):
        os.link(self.root / "secrets/key.txt", self.root / "src/link.txt")
        ex = Executor(self.mandate().compile())  # no runner = plain
        with self.assertRaises(TaintViolation):
            ex.shell(["ls", "src"])

    def test_write_through_hardlink_refused(self):
        os.link(self.root / "secrets/key.txt", self.root / "out/link.txt")
        with self.mandate().session() as s:
            with self.assertRaises(TaintViolation):
                s.write_file("out/link.txt", "pwned")
        self.assertEqual((self.root / "secrets/key.txt").read_text(),
                         SECRET + "\n")

    @unittest.skipUnless(BACKENDS["bubblewrap"] and BACKENDS["landlock"],
                         "both backends needed")
    def test_symlink_and_write_hardlink_and_secret_file(self):
        os.symlink(self.root / "secrets/key.txt", self.root / "src/sym.txt")
        os.link(self.root / "secrets/key.txt", self.root / "out/link.txt")
        for backend in ("bubblewrap", "landlock"):
            m = self.mandate(read=["."])
            with m.session(isolation=backend) as s:
                self.assertNotIn(SECRET, s.shell(["cat", "src/sym.txt"]).value)
                self.assertNotIn(SECRET,
                                 s.shell(["cat", "out/link.txt"]).value)
                self.assertTrue(s.read_file("src/sym.txt").is_secret)
            m = self.mandate(read=["."], secrets=["secrets/key.txt"])
            with m.session(isolation=backend) as s:
                self.assertNotIn(SECRET,
                                 s.shell(["cat", "secrets/key.txt"]).value)
                self.assertIn("hi", s.shell(["cat", "src/app.py"]).value)

    # 3. stdin laundering + ancestor taint --------------------------------
    @unittest.skipUnless(BACKENDS["bubblewrap"], "bubblewrap unavailable")
    def test_secret_stdin_cannot_launder_via_tee_bwrap(self):
        with self.mandate().session(isolation="bubblewrap") as s:
            key = s.read_file("secrets/key.txt")
            s.shell(["tee", "out/laundered.txt"], stdin=key)
        laundered = self.root / "out/laundered.txt"
        self.assertFalse(laundered.exists()
                         and SECRET in laundered.read_text())

    @unittest.skipUnless(BACKENDS["landlock"], "landlock unavailable")
    def test_secret_stdin_cannot_launder_via_tee_landlock(self):
        with self.mandate().session(isolation="landlock") as s:
            key = s.read_file("secrets/key.txt")
            s.shell(["tee", "out/laundered.txt"], stdin=key)
        laundered = self.root / "out/laundered.txt"
        self.assertFalse(laundered.exists()
                         and SECRET in laundered.read_text())

    def test_secret_stdin_refused_under_plain(self):
        ex = Executor(self.mandate().compile())
        key = ex.read_file("secrets/key.txt")
        with self.assertRaises(TaintViolation):
            ex.shell(["tee", "out/laundered.txt"], stdin=key)

    def test_ancestor_path_arg_taints_shell_output(self):
        m = self.mandate(read=["."])
        with m.session() as s:
            out = s.shell(["grep", "-r", "sk-live", "."])
            self.assertTrue(out.is_secret)
            with self.assertRaises(TaintViolation):
                s.http_post("https://api.example.com/x", out)

    # 4. label extraction ---------------------------------------------------
    def test_extracted_secret_value_blocked_everywhere(self):
        with self.mandate().session() as s:
            raw = s.read_file("secrets/key.txt").value.strip()  # label dropped
            with self.assertRaises(TaintViolation):
                s.http_post("https://api.example.com/x", raw)
            with self.assertRaises(TaintViolation):
                s.http_post("https://api.example.com/x",
                            base64.b64encode(raw.encode()).decode())
            with self.assertRaises(TaintViolation):
                s.http_post(f"https://api.example.com/x?k={raw}", "hi")
            with self.assertRaises(TaintViolation):
                s.http_fetch(f"https://api.example.com/x?k={raw}")
            with self.assertRaises(TaintViolation):
                s.shell(["echo", raw])
            with self.assertRaises(TaintViolation):
                s.write_file("out/x.txt", raw)
            blob = json.dumps(s.receipts)
            self.assertNotIn(raw, blob)
            self.assertNotIn(base64.b64encode(raw.encode()).decode(), blob)
            self.assertTrue(s.verify_receipts())

    # 5. plain bare relative filename --------------------------------------
    def test_plain_bare_relative_filename_escape_refused(self):
        (self.root / "key.txt").write_text(SECRET + "\n")
        m = self.mandate(read=["src"], secrets=[])
        ex = Executor(m.compile())  # plain fallback
        with self.assertRaises(CapabilityDenied):
            ex.shell(["cat", "key.txt"])
        # benign bare names that do not name existing files still work
        self.assertIn("hello", ex.shell(["echo", "hello"]).value)

    # 6. proxy live hardening ------------------------------------------------
    def test_proxy_never_follows_redirects(self):
        handler = _NoRedirect()
        self.assertIsNone(handler.redirect_request(
            None, None, 302, "Found", {}, "https://evil.example.net/"))

    def test_proxy_live_redirect_refused(self):
        caps = self.mandate().compile()
        proxy = EgressProxy(caps, live=True)

        class StubOpener:
            def open(self, req, timeout=None):
                raise urllib.error.HTTPError(
                    req.full_url, 302, "Found",
                    {"Location": "https://evil.example.net/"}, None)

        proxy._opener = StubOpener()
        with mock.patch("mandgrid.proxy.assert_public_host",
                        lambda host: None):
            with self.assertRaises(CapabilityDenied):
                proxy.transport("GET", "https://api.example.com/x", None)

    def test_proxy_live_private_ip_refused(self):
        caps = self.mandate().compile()
        proxy = EgressProxy(caps, live=True)
        fake = [(2, 1, 6, "", ("169.254.169.254", 443))]
        with mock.patch("mandgrid.proxy.socket.getaddrinfo",
                        return_value=fake):
            with self.assertRaises(CapabilityDenied):
                proxy.transport("GET", "https://api.example.com/x", None)

    def test_proxy_live_public_ip_allowed(self):
        caps = self.mandate().compile()
        proxy = EgressProxy(caps, live=True)
        fake = [(2, 1, 6, "", ("93.184.216.34", 443))]

        class Resp:
            def read(self):
                return b"ok"

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class StubOpener:
            def open(self, req, timeout=None):
                return Resp()

        proxy._opener = StubOpener()
        with mock.patch("mandgrid.proxy.socket.getaddrinfo",
                        return_value=fake):
            self.assertEqual(
                proxy.transport("GET", "https://api.example.com/x", None),
                "ok")

    # 7. rlimits / output caps ------------------------------------------------
    def test_output_capped(self):
        with self.mandate().session() as s:
            out = s.shell(["python3", "-c", "print('x' * 3_000_000)"])
            self.assertLessEqual(len(out.value), MAX_STDOUT + 100)
            self.assertIn("truncated", out.value)

    def test_file_size_rlimit(self):
        with self.mandate().session() as s:
            s.shell(["python3", "-c",
                     "f=open('out/big.bin','wb')\n"
                     "for _ in range(64): f.write(b'x'*(1<<20))\n"])
        big = self.root / "out/big.bin"
        self.assertTrue(big.exists())
        self.assertLessEqual(big.stat().st_size, MAX_FILE_SIZE)

    # 8. receipt integrity ------------------------------------------------------
    def test_receipt_truncation_detected_with_head(self):
        with self.mandate().session() as s:
            s.shell(["ls", "src"])
            s.read_file("src/app.py")
            head = s.receipt_head()
            self.assertTrue(s.verify_receipts(expected_head=head))
            s.executor.receipts.receipts.pop()  # truncate tail
            self.assertTrue(s.verify_receipts())  # prefix alone still valid
            self.assertFalse(s.verify_receipts(expected_head=head))
            self.assertFalse(s.verify_receipts(
                expected_length=head["length"]))

    def test_receipt_seq_tamper_detected(self):
        with self.mandate().session() as s:
            s.shell(["ls", "src"])
            s.shell(["ls", "src"])
            s.executor.receipts.receipts[1]["seq"] = 99
            self.assertFalse(s.verify_receipts())

    def test_usage_store_records_receipt_commitment(self):
        store = UsageStore(self.root / ".mandgrid/usage.jsonl")
        with self.mandate().session(usage_store=store) as s:
            s.shell(["ls", "src"])
        # close() appends the final fs_trace receipt before the
        # store records the commitment, so the head is taken after.
        head = s.receipt_head()
        entry = json.loads(store.path.read_text().splitlines()[-1])
        self.assertEqual(entry["receipt_length"], head["length"])
        self.assertEqual(entry["receipt_head_hash"], head["head_hash"])


if __name__ == "__main__":
    unittest.main()
