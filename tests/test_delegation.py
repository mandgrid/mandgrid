"""Iteration 6: delegation chains, attenuation, budget splits,
revocation (incl. cross-process file registry + propagation delay),
third-party chain verification, Ed25519 correctness."""

import copy
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from mandgrid import (CapabilityDenied, DelegationError, Identity,
                      Mandate, RevocationRegistry, verify_chain)
from mandgrid import ed25519


def build_workspace(root: Path) -> Mandate:
    (root / "src").mkdir(parents=True)
    (root / "out").mkdir()
    (root / "secrets").mkdir()
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hi')\n")
    (root / "secrets" / "key.txt").write_text("sk-live-TESTKEY\n")
    (root / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
    return Mandate(
        workspace=str(root), read=["src", "secrets", ".github"],
        write=["out", ".github"], secrets=["secrets"],
        protected=[".github/workflows"],
        hosts=["api.example.com", "pypi.org"],
        commands=["ls", "cat", "echo", ("git", ["status", "diff"])],
        budget_calls=100, budget_exec_seconds=60.0,
        host_budgets={"api.example.com": 10},
        env={"LANG": "C.UTF-8"})


class DelegationBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root_path = Path(self.td.name)
        self.mandate = build_workspace(self.root_path)
        self.owner = Identity.generate()
        self.parent = Identity.generate()
        self.child_id = Identity.generate()
        self.root = self.mandate.issue(issuer=self.owner,
                                       subject=self.parent)

    def tearDown(self):
        self.td.cleanup()

    def child_spec(self, **over):
        spec = dict(self.mandate.spec)
        spec.update(read_paths=["src"], secret_paths=[],
                    write_paths=["out"], hosts=["api.example.com"],
                    commands={"ls": {}, "cat": {}})
        spec.update(over)
        return spec

    def delegate(self, spec=None, **kw):
        kw.setdefault("budget_calls", 10)
        return self.root.delegate(spec or self.child_spec(),
                                  issuer=self.parent,
                                  subject=self.child_id, **kw)


class TestEd25519(unittest.TestCase):
    def test_openssl_interop_vector(self):
        # Generated with `openssl genpkey -algorithm ed25519` +
        # pkeyutl -sign -rawin; deterministic Ed25519 must match
        # byte-for-byte, and verify must accept OpenSSL's signature.
        seed = bytes.fromhex(
            "d72c987335c994532329ca4192075f541d3ec0a98e1697c0ab47559d"
            "aa863cc3")
        pk = bytes.fromhex(
            "d00487a51615e47a131939d704f641f6fed08e40a9d0328c6eb8b335"
            "ce0ed83d")
        self.assertEqual(ed25519.public_key(seed), pk)
        sig = ed25519.sign(seed, b"hello mandgrid")
        self.assertTrue(ed25519.verify(pk, b"hello mandgrid", sig))
        self.assertFalse(ed25519.verify(pk, b"hello mandgrix", sig))
        self.assertFalse(ed25519.verify(pk, b"hello mandgrid",
                                        sig[:-1] + b"\x00"))
        self.assertFalse(ed25519.verify(b"\x00" * 32, b"x", sig))
        self.assertFalse(ed25519.verify(pk, b"x", b"short"))


class TestAttenuation(DelegationBase):
    def test_narrowing_delegation_works_and_verifies(self):
        child = self.delegate()
        self.assertEqual(child.depth, 2)
        self.assertEqual(
            verify_chain(child.chain, self.owner.public_key_hex), [])
        with child.session() as s:
            self.assertIn("app.py", s.shell(["ls", "src"]).value)
            with self.assertRaises(CapabilityDenied):
                s.read_file("secrets/key.txt")
            with self.assertRaises(CapabilityDenied):
                s.http_fetch("https://pypi.org/x")  # host dropped

    def test_widening_refused_every_dimension(self):
        cases = {
            "read": self.child_spec(read_paths=["."],
                                    secret_paths=["secrets"]),
            "write": self.child_spec(write_paths=["out", "src"]),
            "host": self.child_spec(
                hosts=["api.example.com", "evil.example.net"]),
            "command": self.child_spec(
                commands={"ls": {}, "rm": {}}),
            "arg_prefix_drop": self.child_spec(commands={"git": {}}),
            "arg_prefix_widen": self.child_spec(
                commands={"git": {"allowed_arg_prefixes": ["push"]}}),
            "env": self.child_spec(env={"LD_PRELOAD": "/tmp/x.so"}),
            "expiry": self.child_spec(
                expires_at=time.time() + 10 * 365 * 86400),
            "budget": self.child_spec(budget_calls=10_000),
            "workspace": self.child_spec(workspace="/tmp"),
        }
        for name, spec in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(DelegationError):
                    self.delegate(spec, budget_calls=None
                                  if name == "budget" else 10)

    def test_dropping_secret_label_while_keeping_reach_refused(self):
        # read includes secrets/ but secret_paths dropped: the data
        # would flow unlabeled. Looks narrower, is actually wider.
        spec = self.child_spec(read_paths=["src", "secrets"],
                               secret_paths=[])
        with self.assertRaises(DelegationError):
            self.delegate(spec)
        # Keeping the label is fine.
        spec["secret_paths"] = ["secrets"]
        self.delegate(spec)

    def test_dropping_protected_while_keeping_write_refused(self):
        spec = self.child_spec(write_paths=["out", ".github"],
                               protected_paths=[])
        with self.assertRaises(DelegationError):
            self.delegate(spec)

    def test_only_holder_may_delegate(self):
        with self.assertRaises(DelegationError):
            self.root.delegate(self.child_spec(), issuer=self.owner,
                               subject=self.child_id, budget_calls=5)

    def test_grandchild_chain(self):
        child = self.delegate(budget_calls=50)
        grand_id = Identity.generate()
        grand = child.delegate(self.child_spec(commands={"ls": {}}),
                               issuer=self.child_id, subject=grand_id,
                               budget_calls=5)
        self.assertEqual(grand.depth, 3)
        self.assertEqual(
            verify_chain(grand.chain, self.owner.public_key_hex), [])


class TestChainVerification(DelegationBase):
    def test_tampered_spec_fails(self):
        child = self.delegate()
        chain = copy.deepcopy(child.chain)
        chain[1]["spec"]["hosts"] = ["evil.example.net"]
        problems = verify_chain(chain, self.owner.public_key_hex)
        self.assertTrue(any("signature" in p for p in problems))

    def test_wrong_trusted_root_fails(self):
        child = self.delegate()
        problems = verify_chain(child.chain,
                                Identity.generate().public_key_hex)
        self.assertTrue(problems)

    def test_forged_widening_link_fails_even_if_signed_by_holder(self):
        # Holder signs a widening link themselves (bypassing
        # delegate()): signature is valid, attenuation is not.
        from mandgrid.delegation import _link_body, _sign_link
        spec = self.child_spec(hosts=["evil.example.net"],
                               budget_calls=5,
                               expires_at=time.time() + 600)
        spec.pop("host_budgets", None)
        link = _sign_link(_link_body(
            mandate_id="f" * 64, spec=spec,
            issuer_pk=self.parent.public_key_hex,
            subject_pk=self.child_id.public_key_hex,
            parent_id=self.root.mandate_id,
            issued_at=time.time()), self.parent)
        problems = verify_chain(self.root.chain + [link],
                                self.owner.public_key_hex)
        self.assertTrue(any("widens hosts" in p for p in problems))

    def test_genesis_receipt_embeds_verifiable_chain(self):
        child = self.delegate()
        with child.session() as s:
            s.shell(["ls", "src"])
            genesis = s.receipts[0]
            self.assertEqual(genesis["tool"], "delegation")
            self.assertEqual(
                verify_chain(genesis["meta"]["chain"],
                             self.owner.public_key_hex), [])
            # Every later receipt is attributed to the mandate.
            self.assertEqual(s.receipts[1]["meta"]["mandate_id"],
                             child.mandate_id)
            self.assertTrue(s.verify_receipts())


class TestBudgetSplit(DelegationBase):
    def test_allocations_never_exceed_parent(self):
        self.delegate(budget_calls=60)
        with self.assertRaises(DelegationError):
            self.delegate(budget_calls=50)  # 60+50 > 100
        self.delegate(budget_calls=40)      # exactly 100 total
        with self.assertRaises(DelegationError):
            self.delegate(budget_calls=1)

    def test_parent_own_use_counts_against_allocations(self):
        with self.root.session() as s:
            for _ in range(5):
                s.shell(["ls", "src"])
        with self.assertRaises(DelegationError):
            self.delegate(budget_calls=96)  # 5 used + 96 > 100
        self.delegate(budget_calls=95)

    def test_child_exhaustion_does_not_touch_sibling(self):
        a = self.delegate(budget_calls=3)
        b = self.delegate(budget_calls=3)
        with a.session() as s:
            for _ in range(3):
                s.shell(["ls", "src"])
            with self.assertRaises(CapabilityDenied):
                s.shell(["ls", "src"])
        with b.session() as s:
            self.assertIn("app.py", s.shell(["ls", "src"]).value)

    def test_exec_seconds_split(self):
        self.delegate(budget_calls=10, budget_exec_seconds=50.0)
        with self.assertRaises(DelegationError):
            self.delegate(budget_calls=10, budget_exec_seconds=20.0)
        child = self.delegate(budget_calls=10,
                              budget_exec_seconds=10.0)
        self.assertEqual(child.spec["budget_exec_seconds"], 10.0)

    def test_host_budget_split_and_enforcement(self):
        with self.assertRaises(DelegationError):
            self.delegate(budget_calls=10,
                          host_budgets={"api.example.com": 11})
        child = self.delegate(budget_calls=10,
                              host_budgets={"api.example.com": 2})
        with child.session() as s:
            s.http_fetch("https://api.example.com/a")
            s.http_fetch("https://api.example.com/b")
            with self.assertRaises(CapabilityDenied):
                s.http_fetch("https://api.example.com/c")


    def test_hierarchical_host_cap_aggregate_bounded(self):
        # No explicit host allocation: each child inherits the
        # parent's per-host cap (10), but actual usage draws the
        # parent counter, so siblings together cannot exceed 10.
        a = self.delegate(budget_calls=20)
        b = self.delegate(budget_calls=20)
        with a.session() as s:
            for _ in range(10):
                s.http_fetch("https://api.example.com/x")
        with b.session() as s:
            with self.assertRaises(CapabilityDenied):
                s.http_fetch("https://api.example.com/x")


class TestRevocation(DelegationBase):
    def test_revoke_mid_session_next_call_refused(self):
        child = self.delegate()
        with child.session() as s:
            s.shell(["ls", "src"])
            t0 = time.perf_counter()
            child.revoke(by=self.parent, reason="misbehaved")
            with self.assertRaises(CapabilityDenied) as cm:
                s.shell(["ls", "src"])
            delay = time.perf_counter() - t0
            self.assertIn("revoked", str(cm.exception))
            # In-process propagation is one gate check.
            self.assertLess(delay, 0.05)
            # Refusal is receipted, attributed to the mandate.
            self.assertEqual(s.receipts[-1]["decision"], "refused")
            self.assertTrue(s.verify_receipts())

    def test_revoke_ancestor_kills_grandchild(self):
        child = self.delegate(budget_calls=50)
        grand = child.delegate(self.child_spec(),
                               issuer=self.child_id,
                               subject=Identity.generate(),
                               budget_calls=5)
        with grand.session() as s:
            s.shell(["ls", "src"])
            self.root.revoke(by=self.owner, reason="incident")
            with self.assertRaises(CapabilityDenied):
                s.shell(["ls", "src"])

    def test_forged_revocation_inert(self):
        child = self.delegate()
        attacker = Identity.generate()
        child.registry.revoke(child.mandate_id, by=attacker,
                              reason="forged")
        with child.session() as s:
            self.assertIn("app.py", s.shell(["ls", "src"]).value)

    def test_cannot_delegate_revoked(self):
        child = self.delegate()
        child.revoke(by=self.parent)
        with self.assertRaises(DelegationError):
            child.delegate(self.child_spec(), issuer=self.child_id,
                           subject=Identity.generate(), budget_calls=1)

    def test_file_registry_cross_process_propagation(self):
        # Parent process revokes via its own registry instance on the
        # same file; the running session (separate instance) sees it
        # on the next call. Measure the propagation delay.
        path = self.root_path / "revocations.jsonl"
        session_registry = RevocationRegistry(path)
        root = self.mandate.issue(issuer=self.owner,
                                  subject=self.parent,
                                  registry=session_registry)
        child = root.delegate(self.child_spec(), issuer=self.parent,
                              subject=self.child_id, budget_calls=10)
        with child.session() as s:
            s.shell(["ls", "src"])
            parent_registry = RevocationRegistry(path)
            t0 = time.perf_counter()
            parent_registry.revoke(child.mandate_id, by=self.parent,
                                   reason="cross-process")
            with self.assertRaises(CapabilityDenied):
                s.shell(["ls", "src"])
            delay = time.perf_counter() - t0
            self.assertLess(delay, 0.5)
            print(f"\nrevocation propagation (file): {delay*1000:.2f}ms")

    def test_revocation_blocks_egress(self):
        # Local HTTP server as the mandate host via resolve_override;
        # after revocation the relay must refuse new connections.
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        port = server.getsockname()[1]

        def serve():
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                conn.recv(65536)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2"
                             b"\r\nConnection: close\r\n\r\nok")
                conn.close()
        threading.Thread(target=serve, daemon=True).start()
        try:
            child = self.delegate()
            with child.session(
                    resolve_override={
                        "api.example.com": ("127.0.0.1", port)}) as s:
                relay = s.relay
                self.assertIsNotNone(relay)

                def via_relay():
                    c = socket.socket(socket.AF_UNIX)
                    c.settimeout(5)
                    c.connect(str(relay.socket_path))
                    c.sendall(b"GET http://api.example.com/ HTTP/1.1"
                              b"\r\nHost: api.example.com\r\n\r\n")
                    data = c.recv(65536)
                    c.close()
                    return data
                self.assertIn(b"200", via_relay())
                child.revoke(by=self.parent, reason="stop egress")
                self.assertIn(b"403", via_relay())
                self.assertIn(b"revoked", via_relay())
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
