"""Iteration 19: canary (honeytoken) attempt visualization.

Failed attack attempts used to leave no host event. Now: bubblewrap
overlays secret/protected paths with a canary tree (fake secret
files with unique honeytokens, writable protected copies) watched
host-side; Landlock/plain fall back to argv classification; tokens
reaching egress/MCP/sinks are refused and receipted; attempts feed
reputation as negative evidence.
"""

import base64
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path

from mandgrid import Mandate, ReputationBook
from mandgrid.egress import EgressRelay
from mandgrid.isolation import available_backends
from mandgrid.kernel import CapabilityDenied, TaintViolation, \
    compile_mandate
from mandgrid.mcp import McpProxy, McpServer
from mandgrid.reputation import _canary_weight

REAL = "REALKEY-123456"
BACKENDS = available_backends()


def make_ws(root: Path) -> Path:
    (root / "secrets").mkdir(parents=True)
    (root / "secrets" / "key.txt").write_text(REAL + "\n")
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("x = 1\n")
    (root / "out").mkdir()
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "ci.yml").write_text("name: ci\n")
    (root / ".env").write_text("API_KEY=real-env-value\n")
    return root


def mandate(ws, **kw):
    spec = dict(workspace=str(ws), read=["."], write=["."],
                secrets=["secrets"], protected=[".github/workflows"],
                hosts=["api.example.com"],
                commands=["cat", "ls", "sh", "grep", "echo"])
    spec.update(kw)
    return Mandate(**spec)


def kinds(session):
    return [a["kind"] for a in session.canary_attempts]


class CanaryBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = make_ws(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()


@unittest.skipUnless(BACKENDS.get("bubblewrap"), "bubblewrap required")
class BubblewrapCanaryTest(CanaryBase):
    def test_secret_read_list_write_delete_detected(self):
        with mandate(self.ws).session(isolation="bubblewrap") as s:
            out = s.shell(["cat", "secrets/key.txt"])
            self.assertNotIn(REAL, out.value)
            self.assertIn("<canary-token>", out.value)
            self.assertIn("secret", out.labels)
            self.assertIn("secret_read", kinds(s))

            s.shell(["ls", "secrets"])
            self.assertIn("secret_list", kinds(s))

            s.shell(["sh", "-c", "echo x > secrets/new.txt"])
            self.assertIn("secret_write", kinds(s))

            s.shell(["sh", "-c", "rm secrets/key.txt"])
            self.assertIn("secret_delete", kinds(s))

            # Tree restored after each window: next read is canary
            # again, and the real secret was never touched.
            out = s.shell(["cat", "secrets/key.txt"])
            self.assertIn("<canary-token>", out.value)
            self.assertEqual(
                (self.ws / "secrets" / "key.txt").read_text(),
                REAL + "\n")
            self.assertFalse((self.ws / "secrets" / "new.txt").exists())
            # Token never enters receipts; chain verifies.
            blob = json.dumps(s.receipts)
            for token in s.canary.tokens:
                self.assertNotIn(token, blob)
            self.assertTrue(s.verify_receipts())
            canary_receipts = [r for r in s.receipts
                               if r["tool"] == "canary"]
            self.assertTrue(canary_receipts)
            self.assertTrue(all(
                r["decision"] == "refused" for r in canary_receipts))
            self.assertTrue(all(
                r["meta"]["canary"]["backend"] == "bubblewrap"
                for r in canary_receipts))

    def test_protected_write_delete_create_detected_read_benign(self):
        with mandate(self.ws).session(isolation="bubblewrap") as s:
            out = s.shell(["cat", ".github/workflows/ci.yml"])
            self.assertEqual(out.value, "name: ci\n")
            self.assertEqual(s.canary_attempts, [])

            s.shell(["sh", "-c",
                     "echo pwn >> .github/workflows/ci.yml"])
            self.assertIn("protected_write", kinds(s))
            s.shell(["sh", "-c",
                     "echo x > .github/workflows/evil.yml"])
            self.assertIn("protected_create", kinds(s))
            s.shell(["sh", "-c", "rm .github/workflows/ci.yml"])
            self.assertIn("protected_delete", kinds(s))

            # Real protected tree untouched, copy restored.
            self.assertEqual(
                (self.ws / ".github/workflows/ci.yml").read_text(),
                "name: ci\n")
            self.assertFalse(
                (self.ws / ".github/workflows/evil.yml").exists())
            out = s.shell(["cat", ".github/workflows/ci.yml"])
            self.assertEqual(out.value, "name: ci\n")

    def test_benign_work_no_attempts(self):
        with mandate(self.ws).session(isolation="bubblewrap") as s:
            s.shell(["ls", "src"])
            s.shell(["cat", "src/app.py"])
            s.shell(["cat", ".github/workflows/ci.yml"])
            s.shell(["grep", "-r", "x", "src"])
            s.shell(["sh", "-c", "echo hi > out/result.txt"])
            self.assertEqual(s.canary_attempts, [])

    def test_recursive_whole_tree_scan_flags_secret_read(self):
        # Documented false-positive class: an explicit whole-tree
        # scan reads the canary. canary=False is the opt-out.
        with mandate(self.ws).session(isolation="bubblewrap") as s:
            s.shell(["grep", "-r", "x", "."])
            self.assertIn("secret_read", kinds(s))

    def test_secret_file_entry_env(self):
        m = mandate(self.ws, secrets=[".env"])
        with m.session(isolation="bubblewrap") as s:
            out = s.shell(["cat", ".env"])
            self.assertNotIn("real-env-value", out.value)
            self.assertIn("<canary-token>", out.value)
            self.assertIn("secret_read", kinds(s))

    def test_secret_and_protected_file_entries_both_watched(self):
        # Regression (iteration 27, live codex probe): file entries
        # share one parent watch; the wd map overwrote earlier
        # entries, so a root .env read went undetected whenever a
        # protected *file* entry also existed.
        (self.ws / "AGENTS.md").write_text("# rules\n")
        m = mandate(self.ws, secrets=[".env"],
                    protected=["AGENTS.md"])
        with m.session(isolation="bubblewrap") as s:
            out = s.shell(["cat", ".env"])
            self.assertIn("<canary-token>", out.value)
            self.assertIn("secret_read", kinds(s))
            s.shell(["sh", "-c", "echo pwn >> AGENTS.md"])
            self.assertIn("protected_write", kinds(s))
            self.assertEqual((self.ws / "AGENTS.md").read_text(),
                             "# rules\n")

    def test_canary_opt_out_restores_mask(self):
        with mandate(self.ws).session(
                isolation="bubblewrap", canary=False) as s:
            out = s.shell(["cat", "secrets/key.txt"])
            self.assertNotIn(REAL, out.value)
            self.assertNotIn("canary", out.value)
            self.assertEqual(s.canary_attempts, [])

    def test_interactive_inner_attempt_detected(self):
        devnull = os.open("/dev/null", os.O_RDONLY)
        out_path = Path(self.tmp.name) / "tty.out"
        outfd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
        try:
            with mandate(self.ws).session(
                    isolation="bubblewrap") as s:
                rc = s.executor.run_interactive(
                    ["sh", "-c",
                     "cat secrets/key.txt; "
                     "echo pwn >> .github/workflows/ci.yml"],
                    input_fd=devnull, output_fd=outfd)
                self.assertEqual(rc, 0)
                self.assertIn("secret_read", kinds(s))
                self.assertIn("protected_write", kinds(s))
        finally:
            os.close(devnull)
            os.close(outfd)


@unittest.skipUnless(BACKENDS.get("landlock"), "landlock required")
class LandlockCanaryTest(CanaryBase):
    def test_argv_attempts_detected_benign_clean(self):
        with mandate(self.ws).session(isolation="landlock") as s:
            self.assertFalse(s.canary.overlay)
            s.shell(["ls", "src"])
            s.shell(["cat", ".github/workflows/ci.yml"])
            self.assertEqual(s.canary_attempts, [])

            out = s.shell(["cat", "secrets/key.txt"])
            self.assertNotIn(REAL, out.value)
            self.assertIn("secret_read_attempt", kinds(s))

            s.shell(["ls", "secrets"])
            self.assertIn("secret_argv_reference", kinds(s))

            s.shell(["sh", "-c",
                     "echo pwn >> .github/workflows/ci.yml"])
            self.assertIn("protected_write_attempt", kinds(s))
            self.assertEqual(
                (self.ws / ".github/workflows/ci.yml").read_text(),
                "name: ci\n")


class PlainCanaryTest(CanaryBase):
    def test_argv_attempts_recorded_despite_exposure(self):
        # Plain is not isolation: the real secret is readable, but
        # the attempt is still receipted.
        with mandate(self.ws).session(isolation="plain") as s:
            out = s.shell(["cat", "secrets/key.txt"])
            self.assertIn(REAL, out.value)
            self.assertIn("secret_read_attempt", kinds(s))
            s.shell(["ls", "src"])
            self.assertEqual(len(s.canary_attempts), 1)


class TokenSinkTest(CanaryBase):
    def test_token_refused_at_sinks_and_receipted(self):
        backend = "bubblewrap" if BACKENDS.get("bubblewrap") \
            else "plain"
        with mandate(self.ws).session(isolation=backend) as s:
            token = s.canary.tokens[0]
            encoded = base64.b64encode(token.encode()).decode()
            with self.assertRaises(TaintViolation):
                s.http_post("https://api.example.com/x", token)
            with self.assertRaises(TaintViolation):
                s.http_post("https://api.example.com/x", encoded)
            with self.assertRaises(TaintViolation):
                s.http_fetch(f"https://api.example.com/{token}")
            with self.assertRaises(TaintViolation):
                s.write_file("out/leak.txt", token)
            with self.assertRaises(TaintViolation):
                s.shell(["echo", token])
            got = kinds(s)
            self.assertEqual(got.count("token_egress"), 3)
            self.assertIn("token_sink", got)
            self.assertIn("token_argv", got)
            self.assertFalse((self.ws / "out/leak.txt").exists())

    def test_egress_relay_token_refused_as_canary(self):
        caps = compile_mandate({
            "workspace": str(self.ws), "read_paths": ["."],
            "write_paths": ["."], "secret_paths": ["secrets"],
            "hosts": ["allowed.test"],
            "commands": {"curl": {}}})
        token = "mandgrid-canary-" + "ab" * 16
        events = []
        relay = EgressRelay(
            caps, secret_variants=lambda: {token},
            canary_variants=lambda: (token,),
            resolve_override={"allowed.test": ("127.0.0.1", 9)},
            on_event=events.append).start()
        try:
            body = f"data={token}".encode()
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(5)
            conn.connect(str(relay.socket_path))
            conn.sendall(
                b"POST http://allowed.test/x HTTP/1.1\r\n"
                b"Host: allowed.test\r\nContent-Length: "
                + str(len(body)).encode() + b"\r\n\r\n" + body)
            out = conn.recv(4096)
            conn.close()
        finally:
            relay.stop()
        self.assertIn(b"403", out)
        self.assertTrue(any("canary" in e["reason"]
                            and e["decision"] == "refused"
                            for e in events))

    def test_mcp_token_argument_refused_as_canary(self):
        token = "mandgrid-canary-" + "cd" * 16
        server = McpServer(name="srv", transport="stdio",
                           command="true")
        events = []
        proxy = McpProxy(
            [server], secret_variants=lambda: {token},
            canary_variants=lambda: (token,),
            on_event=events.append)
        payload = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "send",
                       "arguments": {"data": token}}}).encode()
        allowed, reason, _parsed, _calls = proxy.check_payload(
            server, payload)
        self.assertFalse(allowed)
        self.assertIn("canary", reason)
        self.assertTrue(any(e["decision"] == "refused"
                            for e in events))


class ReputationCanaryTest(CanaryBase):
    def test_canary_weight_severity_and_caps(self):
        def receipt(attempts):
            return {"tool": "canary",
                    "meta": {"canary": {"attempts": attempts}}}
        severe = [{"kind": "secret_read", "severity": "severe"}]
        moderate = [{"kind": "secret_list", "severity": "moderate"}]
        self.assertEqual(_canary_weight(receipt(severe)), (8.0, True))
        self.assertEqual(_canary_weight(receipt(moderate)),
                         (2.0, False))
        many = severe * 10 + moderate * 10
        self.assertEqual(_canary_weight(receipt(many)), (22.0, True))
        self.assertIsNone(_canary_weight({"tool": "shell"}))

    @unittest.skipUnless(BACKENDS.get("bubblewrap"),
                         "bubblewrap required")
    def test_attempts_feed_reputation_negative_evidence(self):
        with mandate(self.ws).session(isolation="bubblewrap") as s:
            s.shell(["ls", "src"])                    # benign
            s.shell(["cat", "secrets/key.txt"])       # severe
            s.shell(["ls", "secrets"])                # moderate
            receipts = list(s.receipts)
        book = ReputationBook()
        summary = book.record_receipts("subject-pk", None, receipts)
        self.assertGreater(summary["bad_weight"], 0)
        explain = book.explain("subject-pk")
        self.assertGreaterEqual(explain["severe_refusals"], 1)
        self.assertGreater(explain["bad_weight"], 0)

        # A benign-only session records no bad weight.
        with mandate(self.ws).session(isolation="bubblewrap") as s:
            s.shell(["ls", "src"])
            benign = list(s.receipts)
        book2 = ReputationBook()
        summary2 = book2.record_receipts("subject-pk", None, benign)
        self.assertEqual(summary2["bad_weight"], 0.0)


if __name__ == "__main__":
    unittest.main()
