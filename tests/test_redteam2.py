"""Iteration 26: self red-team round 2 regressions.

New attack surface since round 1 (canary / provider / commerce /
hosted / guest / reputation / spec): attested-presentation
mutation, sibling budget-cap sharing, NaN/Infinity numeric
confusion, hosted cross-tenant path grants, canary encoding
variants, MCP unicode-escape / duplicate-key payloads, egress
header injection, reputation evidence transfer and griefing,
guest share takeover shapes, chain-depth CPU amplification.
Every test here was a demonstrated breakthrough or crash before
the fix, unless marked as a blocked-attack pin.
"""

import base64
import copy
import json
import math
import os
import tempfile
import time
import unittest
from pathlib import Path

from mandgrid import Identity, Mandate, RevocationRegistry
from mandgrid.anchor import make_checkpoint, verify_checkpoint
from mandgrid.canary import CanaryMonitor
from mandgrid.commerce import CommerceAuthorizer
from mandgrid.delegation import _canonical, verify_chain
from mandgrid.egress import EgressRelay
from mandgrid.guest import (GuestError, SnapshotRegistry,
                            verify_signed_config)
from mandgrid.hosted import (BillingAccount, HostedServer,
                             collect_workspace_files)
from mandgrid.kernel import (MandateError, ReceiptChain,
                             compile_mandate)
from mandgrid.mcp import McpProxy, McpServer
from mandgrid.provider import (ProviderError, ProviderVerifier,
                               decode_presentation,
                               make_presentation)
from mandgrid.reputation import ReputationBook, ReputationError

HOST = "api.provider.example"
ACTION = {"kind": "http", "method": "POST", "path": "/v1/orders"}
BODY = b'{"item": "book"}'


class TestNumericConfusion(unittest.TestCase):
    def compile(self, **extra):
        spec = {"workspace": "/tmp", "commands": {}}
        spec.update(extra)
        return compile_mandate(spec)

    def test_nan_inf_expiry_never_compiles(self):
        for extra in ({"expires_at": math.nan},
                      {"expires_at": math.inf},
                      {"ttl_seconds": math.nan},
                      {"ttl_seconds": math.inf},
                      {"budget_exec_seconds": math.nan},
                      {"budget_exec_seconds": math.inf},
                      {"budget_calls": True},
                      {"budget_calls": 1.5},
                      {"commands": {"ls": {"max_args": -1}}}):
            with self.assertRaises(MandateError, msg=str(extra)):
                self.compile(**extra)

    def test_spend_nan_expiry_never_compiles(self):
        spend = {"currency": "USD", "total_minor": 100,
                 "merchants": ["m"], "categories": ["c"],
                 "expires_at": math.nan}
        with self.assertRaises(MandateError):
            self.compile(spend=spend)

    def test_hosted_budget_cap_nan_rejected(self):
        account = BillingAccount("t")
        for cap in (math.nan, math.inf, True, "10"):
            with self.assertRaises(ValueError):
                account.set_budget_cap(cap)


class ProviderBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        (root / "src").mkdir()
        (root / "out").mkdir()
        self.mandate = Mandate(
            workspace=str(root), read=["src"], write=["out"],
            hosts=[HOST], commands=["ls"], budget_calls=100,
            host_budgets={HOST: 5}, mcp_servers=["shop"],
            mcp_tools={"shop": ["search"]})
        self.owner = Identity.generate()
        self.parent = Identity.generate()
        self.child_id = Identity.generate()
        self.attestor = Identity.generate()
        self.registry = RevocationRegistry()
        self.root_mandate = self.mandate.issue(
            issuer=self.owner, subject=self.parent,
            registry=self.registry)
        child_spec = dict(self.mandate.spec)
        child_spec.update(budget_calls=50)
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

    def present(self, delegated=None, subject=None, **kw):
        kw.setdefault("provider_id", "provider-1")
        kw.setdefault("provider_host", HOST)
        kw.setdefault("action", ACTION)
        kw.setdefault("body", BODY)
        return make_presentation(
            delegated or self.child,
            subject=subject or self.child_id, **kw)

    def resign(self, token, identity=None):
        signed = {k: v for k, v in token.items()
                  if k != "signature"}
        token["signature"] = (identity or self.child_id).sign(
            _canonical(signed)).hex()
        return token


class TestAttestedBinding(ProviderBase):
    def attested(self, **kw):
        return self.present(attestor=self.attestor, **kw)

    def test_attested_action_mutation_denied(self):
        token = self.attested()
        token["action"] = {"kind": "mcp", "server": "shop",
                           "tool": "refund"}
        from mandgrid.provider import _request_hash
        token["request_hash"] = _request_hash(token["action"], BODY)
        self.resign(token)
        decision = self.verifier.verify(
            token, action=token["action"], body=BODY)
        self.assertFalse(decision.allowed, decision.reasons)

    def test_attested_amount_and_host_mutation_denied(self):
        for mutate in (
                lambda t: t.update(amount_units=5),
                lambda t: t.update(provider_host="evil.example.net")):
            token = self.attested()
            mutate(token)
            self.resign(token)
            decision = self.verifier.verify(
                token, action=ACTION, body=BODY)
            self.assertFalse(decision.allowed, decision.reasons)

    def test_attested_honest_token_still_allowed(self):
        decision = self.verifier.verify(
            self.attested(), action=ACTION, body=BODY)
        self.assertTrue(decision.allowed, decision.reasons)

    def test_sibling_children_share_parent_cap(self):
        # Parent host cap is 5; two siblings must not each spend 5.
        sibling_id = Identity.generate()
        child_spec = dict(self.mandate.spec)
        child_spec.update(budget_calls=50)
        sibling = self.root_mandate.delegate(
            child_spec, issuer=self.parent, subject=sibling_id,
            budget_calls=50)
        allowed = 0
        for _ in range(5):
            d = self.verifier.verify(
                self.present(), action=ACTION, body=BODY)
            allowed += bool(d.allowed)
        for _ in range(5):
            d = self.verifier.verify(
                self.present(delegated=sibling, subject=sibling_id),
                action=ACTION, body=BODY)
            allowed += bool(d.allowed)
        self.assertEqual(allowed, 5)

    def test_decode_rejects_duplicate_keys_and_nan(self):
        for raw in (b'{"v":1,"amount_units":999,"amount_units":1}',
                    b'{"v":1,"expires_at":NaN}'):
            encoded = base64.urlsafe_b64encode(raw).decode()
            with self.assertRaises(ProviderError):
                decode_presentation(encoded)

    def test_type_confusion_denies_never_crashes(self):
        cases = []
        t = self.present(); t["nonce"] = ["x"]; cases.append(t)
        t = self.present(); del t["nonce"]; cases.append(t)
        t = self.present(); t["amount_units"] = True
        cases.append(self.resign(t))
        t = self.present(); t["expires_at"] = math.nan
        cases.append(self.resign(t))
        t = self.present(attestor=self.attestor)
        t["expires_at"] = math.nan
        cases.append(self.resign(t))
        for token in cases:
            decision = self.verifier.verify(
                token, action=ACTION, body=BODY)
            self.assertFalse(decision.allowed, decision.reasons)


class TestCommerceTypeConfusion(unittest.TestCase):
    def test_list_merchant_denies_never_crashes(self):
        authorizer = CommerceAuthorizer(identity=Identity.generate())
        now = time.time()
        token = {
            "v": 1, "kind": "purchase", "nonce": "n1",
            "issued_at": now, "expires_at": now + 60,
            "intent": {"merchant_id": ["m"], "category": "c",
                       "amount_minor": 100, "currency": "USD",
                       "idempotency_key": "k"},
            "claims": {"mandate_id": "m1", "subject": "s",
                       "root_issuer": "r"}}
        decision = authorizer.authorize(token)
        self.assertFalse(decision["allowed"])


class TestHostedTenantIsolation(unittest.TestCase):
    def setUp(self):
        self.srv = HostedServer(tenants={
            "tokA": {"tenant_id": "A"},
            "tokB": {"tenant_id": "B"}})
        self.acc_a = self.srv._account("tokA")
        self.acc_b = self.srv._account("tokB")

    def tearDown(self):
        self.srv.stop()

    def test_absolute_and_dotdot_grants_rejected(self):
        spec_b = {"workspace": "/x", "read_paths": ["."],
                  "write_paths": ["."], "commands": {"cat": {}}}
        rb = self.srv.create_session(self.acc_b, {
            "mandate": spec_b,
            "files": {"private.txt": base64.b64encode(
                b"B-SECRET").decode()}})
        for grant in (rb["mandate"]["workspace"], "/etc",
                      "../B", "../../etc"):
            spec_a = {"workspace": "/x", "read_paths": [grant],
                      "write_paths": [], "commands": {"cat": {}}}
            with self.assertRaises(Exception, msg=grant):
                self.srv.create_session(
                    self.acc_a, {"mandate": spec_a, "files": {}})

    def test_collect_excludes_hardlinked_secret(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "secrets").mkdir()
            (root / "secrets" / "key.txt").write_text("s3cr3t\n")
            os.link(root / "secrets" / "key.txt",
                    root / "alias.txt")
            (root / "ok.txt").write_text("fine\n")
            files = collect_workspace_files({
                "workspace": str(root),
                "secret_paths": ["secrets"]})
            self.assertIn("ok.txt", files)
            self.assertNotIn("alias.txt", files)


class TestCanaryAndMcpEncoding(unittest.TestCase):
    def test_canary_newline_base64_variant_scanned(self):
        monitor = CanaryMonitor.__new__(CanaryMonitor)
        monitor._token_variants = {}
        monitor.tokens = []
        token = "mandgrid-canary-" + "ab" * 16
        monitor._register_token(token)
        encoded = base64.b64encode((token + "\n").encode()).decode()
        self.assertTrue(monitor.scan_text(encoded))
        self.assertTrue(monitor.scan_text(
            encoded.rstrip("=")))
        self.assertTrue(monitor.scan_text(
            (token + "\n").encode().hex().upper()))

    def proxy(self):
        server = McpServer(name="srv", transport="http",
                           url="https://api.example.com")
        return McpProxy(
            [server], allowed_tools={"srv": {"search"}},
            secret_variants=lambda: {"sk-secret-123456"}), server

    def test_mcp_unicode_escaped_secret_denied(self):
        proxy, server = self.proxy()
        payload = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "search", "arguments": {
                "text": "sk-secret-123456"}}}).encode()
        escaped = payload.replace(b"sk-secret",
                                  b"\\u0073k-secret")
        allowed, reason, _p, _t = proxy.check_payload(server, escaped)
        self.assertFalse(allowed, reason)

    def test_mcp_duplicate_keys_and_bad_params_denied(self):
        proxy, server = self.proxy()
        dup = (b'{"jsonrpc":"2.0","id":1,"method":"tools/list",'
               b'"method":"tools/call","params":'
               b'{"name":"search","arguments":{}}}')
        allowed, _r, _p, _t = proxy.check_payload(server, dup)
        self.assertFalse(allowed)
        bad = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": ["search"]}).encode()
        allowed, _r, _p, _t = proxy.check_payload(server, bad)
        self.assertFalse(allowed)


class TestEgressCrafting(unittest.TestCase):
    def test_negative_chunk_and_content_length_rejected(self):
        class FakeConn:
            def __init__(self, data):
                self.data = data

            def recv(self, _n):
                chunk, self.data = self.data, b""
                return chunk

        with self.assertRaises(ValueError):
            EgressRelay._read_body(
                FakeConn(b"-1\r\nx\r\n0\r\n\r\n"),
                {"transfer-encoding": "chunked"}, b"")
        with self.assertRaises(ValueError):
            EgressRelay._read_body(
                FakeConn(b""), {"content-length": "-5"}, b"hello")


class TestReputationBinding(unittest.TestCase):
    def setUp(self):
        self.signer = Identity.generate()
        self.alice = Identity.generate()
        self.root = Identity.generate()
        chain = ReceiptChain(b"k" * 32)
        chain.default_meta = {"mandate_id": "m-1"}
        for i in range(5):
            chain.append(tool="shell", detail=f"call {i}",
                         decision="executed", reason="ok")
        self.receipts = chain.receipts
        self.checkpoint = make_checkpoint(
            self.receipts, signer=self.signer,
            subject_pk=self.alice.public_key_hex, mandate_id="m-1")
        self.book = ReputationBook(trusted_checkpoint_signers=[
            self.signer.public_key_hex])

    def test_anchored_batch_not_transferable_to_sybil(self):
        sybil = Identity.generate()
        with self.assertRaises(ReputationError):
            self.book.record_receipts(
                sybil.public_key_hex, self.root.public_key_hex,
                self.receipts, checkpoint=self.checkpoint)

    def test_stranger_revocation_griefing_rejected(self):
        stranger = Identity.generate()
        registry = RevocationRegistry()
        record = registry.revoke("m-1", by=stranger,
                                 reason="grief")
        with self.assertRaises(ReputationError):
            self.book.record_revocation(
                record, subject_pk=self.alice.public_key_hex,
                root_issuer_pk=self.root.public_key_hex)

    def test_checkpoint_length_type_confusion_is_problem(self):
        forged = copy.deepcopy(self.checkpoint)
        forged["length"] = "5"
        problems = verify_checkpoint(forged)
        self.assertTrue(problems)


class TestGuestAndChainCrafting(unittest.TestCase):
    def envelope(self, share):
        from mandgrid.vm import sign_vm_config
        config = {
            "schema": "mandgrid-vm/1",
            "network": {"nic": None, "vsock": {}},
            "shares": [share],
            "workspace": {"guest_path": "/workspace"},
            "resources": {}}
        return sign_vm_config(config, Identity.generate())

    def test_share_over_system_dir_or_option_tag_rejected(self):
        for share in (
                {"guest_path": "/etc", "transport": "virtio-fs",
                 "tag": "ws", "readonly": False},
                {"guest_path": "/", "transport": "virtio-fs",
                 "tag": "ws", "readonly": False},
                {"guest_path": "/workspace",
                 "transport": "virtio-fs", "tag": "-o",
                 "readonly": False}):
            with self.assertRaises(GuestError, msg=str(share)):
                verify_signed_config(self.envelope(share))

    def test_resume_generation_bool_rejected(self):
        registry = SnapshotRegistry()
        registry.register("s1", config_digest="d", mandate_id="m",
                          receipt_length=0, receipt_head="h")
        generation = registry.begin_resume("s1")
        self.assertEqual(generation, 1)
        self.assertIsNotNone(registry.check_resume("s1", True))
        self.assertIsNone(registry.check_resume("s1", 1))

    def test_chain_depth_bomb_rejected_cheaply(self):
        problems = verify_chain([{}] * 33, "ab" * 32)
        self.assertTrue(any("too deep" in p for p in problems))


if __name__ == "__main__":
    unittest.main()
