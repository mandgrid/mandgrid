"""VM-2 preparation: guest agent, control protocol, resume
protocol, snapshot registry, guest image assembly.

No VM boots here (no /dev/kvm); transports are unix sockets
standing in for vsock, mounts are a recording fake runner, and
the image build uses fixture binaries. What is pinned: signed
config verification cross-compatible with vm.sign_vm_config,
fail-closed boot/resume, clone guard, deterministic image.
"""
import hashlib
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from mandgrid import Mandate
from mandgrid.delegation import Identity
from mandgrid.guest import (GuestConfig, GuestControlClient,
                            GuestError, HostControlServer,
                            ResumeHandler, SnapshotRegistry,
                            TcpForwarder, apply_mounts, boot,
                            mount_plan, unix_connector,
                            verify_signed_config)
from mandgrid.vm import sign_vm_config

VM_DIR = Path(__file__).resolve().parents[2] / "vm"


def load_build_image():
    spec = importlib.util.spec_from_file_location(
        "build_image", VM_DIR / "build_image.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class GuestTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name) / "ws"
        for d in ("src", "out", "secrets", ".github/workflows"):
            (self.ws / d).mkdir(parents=True)
        (self.ws / "src/app.py").write_text("print(1)\n")
        (self.ws / "secrets/key.txt").write_text("s3cr3t\n")
        self.identity = Identity.generate()
        mandate = Mandate(
            workspace=str(self.ws), read=["."], write=["."],
            secrets=["secrets"], protected=[".github/workflows"],
            hosts=["api.example.com"], commands=["ls"])
        self.config = mandate.vm_config()
        self.envelope = sign_vm_config(self.config, self.identity)

    def tearDown(self):
        self.tmp.cleanup()

    def control_pair(self, **host_kw):
        """Host control server on a unix socket + guest client."""
        sock_path = str(Path(self.tmp.name) / "control.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(sock_path)
        listener.listen(1)
        host = HostControlServer(
            expected_digest=self.config["digest"],
            mandate_id="m1", **host_kw)
        thread = threading.Thread(
            target=lambda: host.serve_connection(listener.accept()[0]),
            daemon=True)
        thread.start()
        client = GuestControlClient(unix_connector(sock_path))
        self.addCleanup(listener.close)
        self.addCleanup(client.close)
        return host, client


class ConfigVerifyTest(GuestTestBase):
    def test_cross_compat_with_vm_signing(self):
        gcfg = GuestConfig.from_envelope(
            self.envelope,
            trusted_pk=self.identity.public_key_hex)
        self.assertEqual(gcfg.digest, self.config["digest"])
        self.assertEqual(gcfg.egress_port, 18080)
        self.assertEqual(gcfg.control_port, 18082)
        self.assertTrue(
            gcfg.proxy_env["HTTPS_PROXY"].startswith(
                "http://127.0.0.1:"))

    def test_tampered_config_refused(self):
        env = json.loads(json.dumps(self.envelope))
        env["config"]["network"]["nic"] = "eth0"
        with self.assertRaises(GuestError):
            verify_signed_config(env)

    def test_wrong_pinned_key_refused(self):
        other = Identity.generate()
        with self.assertRaises(GuestError):
            verify_signed_config(
                self.envelope, trusted_pk=other.public_key_hex)

    def test_unsigned_refused(self):
        with self.assertRaises(GuestError):
            verify_signed_config({"config": self.config})


class MountPlanTest(GuestTestBase):
    def test_shallow_first_and_readonly_flags(self):
        gcfg = GuestConfig.from_envelope(self.envelope)
        plan = mount_plan(gcfg)
        depths = [p["guest_path"].count("/") for p in plan]
        self.assertEqual(depths, sorted(depths))
        for step in plan:
            self.assertEqual(step["argv"][:3],
                             ["mount", "-t", "virtiofs"])
            self.assertEqual(step["argv"][5], step["tag"])
            if step["readonly"]:
                self.assertIn("ro", step["argv"])
        # The protected dir is a read-only nested mount.
        prot = [p for p in plan
                if p["guest_path"].endswith(".github")]
        self.assertTrue(prot and prot[0]["readonly"])
        # No share guest path is the secret dir.
        self.assertFalse(any(
            p["guest_path"].endswith("secrets") for p in plan))

    def test_mount_failure_aborts_boot(self):
        gcfg = GuestConfig.from_envelope(self.envelope)
        plan = mount_plan(gcfg)
        calls = []

        def runner(argv):
            calls.append(argv)
            return 1 if len(calls) == 2 else 0
        with self.assertRaises(GuestError):
            apply_mounts(plan, runner=runner,
                         makedirs=lambda *a, **k: None)


class ForwarderTest(GuestTestBase):
    def test_tcp_forwarded_to_upstream(self):
        # Fake host relay: echo server on a unix socket.
        sock_path = str(Path(self.tmp.name) / "relay.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(sock_path)
        listener.listen(1)

        def echo():
            conn, _ = listener.accept()
            data = conn.recv(4096)
            conn.sendall(b"relay:" + data)
            conn.close()
        threading.Thread(target=echo, daemon=True).start()
        fwd = TcpForwarder(0, unix_connector(sock_path)).start()
        self.addCleanup(fwd.stop)
        self.addCleanup(listener.close)
        with socket.create_connection(
                ("127.0.0.1", fwd.listen_port), timeout=5) as s:
            s.sendall(b"CONNECT api.example.com:443")
            self.assertEqual(s.recv(4096),
                             b"relay:CONNECT api.example.com:443")

    def test_upstream_down_fails_closed(self):
        fwd = TcpForwarder(
            0, unix_connector(str(Path(self.tmp.name) / "nope.sock"))
        ).start()
        self.addCleanup(fwd.stop)
        with socket.create_connection(
                ("127.0.0.1", fwd.listen_port), timeout=5) as s:
            s.settimeout(5)
            self.assertEqual(s.recv(4096), b"")  # closed, no route


class ControlProtocolTest(GuestTestBase):
    def test_hello_and_receipt_flow(self):
        receipts = []
        host, client = self.control_pair(on_receipt=receipts.append)
        gcfg = GuestConfig.from_envelope(self.envelope)
        ack = client.hello(gcfg)
        self.assertTrue(ack["ok"])
        client.send_receipt({"kind": "vm_boot"})
        deadline = time.time() + 5
        while not receipts and time.time() < deadline:
            time.sleep(0.01)
        self.assertEqual(receipts, [{"kind": "vm_boot"}])

    def test_hello_digest_mismatch_refused(self):
        host, client = self.control_pair()
        bad = GuestConfig(dict(self.config, digest="0" * 64))
        with self.assertRaises(GuestError):
            client.hello(bad)


class ResumeProtocolTest(GuestTestBase):
    def make_handler(self, registry=None, revoked=False, **kw):
        receipts = []
        host, client = self.control_pair(
            revoked=lambda mid: revoked,
            on_receipt=receipts.append, snapshots=registry)
        gcfg = GuestConfig.from_envelope(self.envelope)
        client.hello(gcfg)
        handler = ResumeHandler(gcfg, client, **kw)
        return handler, receipts, client

    def test_resume_happy_path_order_and_receipt(self):
        registry = SnapshotRegistry()
        registry.register("snap1", config_digest=self.config["digest"],
                          mandate_id="m1", receipt_length=3,
                          receipt_head="abc")
        gen = registry.begin_resume("snap1", receipt_head="abc")
        handler, receipts, client = self.make_handler(registry)
        old_boot = client.boot_id
        ack = handler.handle({"type": "resume",
                              "snapshot_id": "snap1",
                              "generation": gen,
                              "host_time": time.time()})
        self.assertTrue(ack["ok"])
        self.assertEqual(ack["steps"],
                         ["entropy_reseeded", "clock_within_skew",
                          "revocation_rechecked"])
        self.assertNotEqual(client.boot_id, old_boot)
        deadline = time.time() + 5
        while not receipts and time.time() < deadline:
            time.sleep(0.01)
        self.assertEqual(receipts[0]["kind"], "vm_resume")
        self.assertEqual(receipts[0]["snapshot_id"], "snap1")
        self.assertEqual(receipts[0]["generation"], gen)

    def test_resume_revoked_refused_no_ack(self):
        handler, receipts, _ = self.make_handler(revoked=True)
        with self.assertRaises(GuestError):
            handler.handle({"type": "resume", "snapshot_id": "s",
                            "generation": 1,
                            "host_time": time.time()})

    def test_resume_expired_during_pause_refused(self):
        handler, _, _ = self.make_handler()
        with self.assertRaises(GuestError):
            handler.handle({
                "type": "resume", "snapshot_id": "s", "generation": 1,
                "host_time": handler.gcfg.expires_at + 10})

    def test_resume_large_skew_uncorrectable_refused(self):
        handler, _, _ = self.make_handler(
            set_clock=lambda t: False,
            now=lambda: time.time() - 100000)
        # host_time is real now; guest clock is far behind and the
        # setter fails -> refuse rather than judge expiry on it.
        with self.assertRaises(GuestError):
            handler.handle({"type": "resume", "snapshot_id": "s",
                            "generation": 1,
                            "host_time": time.time()})

    def test_clone_resume_refused_and_stale_generation(self):
        registry = SnapshotRegistry()
        registry.register("snap1", config_digest="d",
                          mandate_id="m1", receipt_length=1,
                          receipt_head="h")
        gen = registry.begin_resume("snap1")
        with self.assertRaises(GuestError):
            registry.begin_resume("snap1")  # second live copy
        self.assertIsNone(registry.check_resume("snap1", gen))
        self.assertIsNotNone(registry.check_resume("snap1", gen + 1))
        registry.end_resume("snap1")
        gen2 = registry.begin_resume("snap1")
        self.assertEqual(gen2, gen + 1)
        self.assertIsNotNone(registry.check_resume("snap1", gen))

    def test_snapshot_receipt_head_mismatch_refused(self):
        registry = SnapshotRegistry()
        registry.register("snap1", config_digest="d",
                          mandate_id="m1", receipt_length=1,
                          receipt_head="head-a")
        with self.assertRaises(GuestError):
            registry.begin_resume("snap1", receipt_head="head-b")
        with self.assertRaises(GuestError):
            registry.register("snap2", config_digest="d",
                              mandate_id="m1", receipt_length=1,
                              receipt_head="h",
                              parent_snapshot_id="unknown")


class BootTest(GuestTestBase):
    def test_boot_sequence_without_exec(self):
        receipts = []
        host, client = self.control_pair(on_receipt=receipts.append)
        # boot() creates its own control client; give it the same
        # unix path via a fresh listener pair instead.
        sock_path = str(Path(self.tmp.name) / "boot-control.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(sock_path)
        listener.listen(1)
        host2 = HostControlServer(
            expected_digest=self.config["digest"], mandate_id="m1")
        threading.Thread(
            target=lambda: host2.serve_connection(
                listener.accept()[0]), daemon=True).start()
        self.addCleanup(listener.close)
        mounts = []
        handles = boot(
            self.envelope,
            trusted_pk=self.identity.public_key_hex,
            control_connect=unix_connector(sock_path),
            egress_connect=unix_connector(
                str(Path(self.tmp.name) / "no-relay.sock")),
            mcp_connect=unix_connector(
                str(Path(self.tmp.name) / "no-mcp.sock")),
            mount_runner=lambda argv: mounts.append(argv) or 0,
            exec_payload=False)
        self.addCleanup(handles["egress"].stop)
        self.addCleanup(handles["mcp"].stop)
        self.addCleanup(handles["control"].close)
        self.assertTrue(mounts)
        self.assertIn("HTTPS_PROXY", handles["env"])
        self.assertEqual(handles["env"]["MANDGRID_VM_CONFIG_DIGEST"],
                         self.config["digest"])


class ImageBuildTest(unittest.TestCase):
    def test_deterministic_image_and_manifest(self):
        build = load_build_image()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            busybox = td / "busybox"
            busybox.write_bytes(b"fake-busybox-fixture")
            python3 = td / "python3"
            python3.write_bytes(b"fake-python-fixture")
            digests = []
            for i in range(2):
                rootfs = td / f"rootfs{i}"
                rootfs.mkdir()
                manifest = build.assemble(
                    rootfs, busybox=busybox, python3=python3,
                    pins={})
                out = td / f"image{i}.tar.gz"
                digests.append(build.write_tar_gz(rootfs, out))
                self.assertIn("usr/lib/mandgrid/guest.py",
                              manifest["files"])
                self.assertIn("init", manifest["files"])
                saved = json.loads(
                    (rootfs / "etc/mandgrid/manifest.json")
                    .read_text())
                self.assertEqual(saved["files"]["bin/busybox"]
                                 ["sha256"],
                                 hashlib.sha256(
                                     b"fake-busybox-fixture")
                                 .hexdigest())
            self.assertEqual(digests[0], digests[1],
                             "same inputs must build byte-identical")

    def test_pin_mismatch_refused(self):
        build = load_build_image()
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            busybox = td / "busybox"
            busybox.write_bytes(b"wrong-binary")
            python3 = td / "python3"
            python3.write_bytes(b"py")
            rootfs = td / "rootfs"
            rootfs.mkdir()
            with self.assertRaises(SystemExit):
                build.assemble(
                    rootfs, busybox=busybox, python3=python3,
                    pins={"busybox": {"sha256": "0" * 64}})

    def test_init_fails_closed(self):
        init = (VM_DIR / "guest" / "init").read_text()
        self.assertIn("set -eu", init)
        self.assertIn("poweroff", init)
        self.assertNotIn("exec /bin/sh", init)
        self.assertIn("mandgrid.guest boot", init)


if __name__ == "__main__":
    unittest.main()
