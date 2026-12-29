"""Seatbelt (macOS) backend: profile generation unit tests.

These run on Linux: they verify the generated SBPL and the backend
selection logic, NOT kernel enforcement. Enforcement can only be
verified on a real Mac -- tools/macos_verify.py is that harness,
and until it passes there, seatbelt is an unverified backend.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid.isolation import (Runner, _probe_seatbelt,
                                available_backends, best_runner,
                                seatbelt_argv, seatbelt_profile)
from mandgrid.kernel import compile_mandate


class SeatbeltProfileTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        root = Path(self.td.name)
        for d in ("src", "out", "secrets", ".github/workflows"):
            (root / d).mkdir(parents=True)
        self.root = root
        self.caps = compile_mandate({
            "workspace": str(root),
            "read_paths": ["."],
            "write_paths": ["."],
            "secret_paths": ["secrets"],
            "protected_paths": [".github/workflows"],
            "hosts": ["api.example.com"],
            "commands": {"ls": {}, "cat": {}},
        })

    def tearDown(self):
        self.td.cleanup()

    def test_deny_default_and_grants(self):
        profile, params = seatbelt_profile(self.caps)
        self.assertIn("(version 1)", profile)
        self.assertIn("(deny default)", profile)
        self.assertIn("(allow file-read-data", profile)
        self.assertIn("(allow file-write*", profile)
        # workspace root is a -D param, not interpolated text
        self.assertIn(str(self.caps.workspace), params.values())
        self.assertNotIn(str(self.caps.workspace), profile)

    def test_secret_and_protected_denies_after_grants(self):
        profile, params = seatbelt_profile(self.caps)
        secret_param = [k for k, v in params.items()
                        if v == str(self.root / "secrets")]
        self.assertTrue(secret_param)
        deny = f'(deny file-read* file-write* (subpath (param "{secret_param[0]}")))'
        self.assertIn(deny, profile)
        # deny comes after the read/write grants (precedence is the
        # thing macos_verify.py must confirm on hardware)
        self.assertGreater(profile.index(deny),
                           profile.index("(allow file-write*"))
        self.assertIn("(deny file-write*", profile)  # protected
        self.assertIn("(deny file-link file-clone)", profile)

    def test_expose_secrets_drops_secret_deny(self):
        profile, _ = seatbelt_profile(self.caps, expose_secrets=True)
        self.assertNotIn("(deny file-read* file-write*", profile)

    def test_read_only_writes_omits_write_grant(self):
        profile, _ = seatbelt_profile(self.caps,
                                      read_only_writes=True)
        self.assertNotIn("(allow file-write* (subpath", profile)

    def test_network_only_forwarder_ports(self):
        profile, _ = seatbelt_profile(self.caps)
        self.assertNotIn("network-outbound", profile)
        profile, _ = seatbelt_profile(self.caps,
                                      network_ports=[18080])
        self.assertIn('(allow network-outbound '
                      '(remote ip "localhost:18080"))', profile)
        self.assertNotIn("network-bind", profile)
        self.assertNotIn("network-inbound", profile)

    def test_unix_socket_literal_param(self):
        profile, params = seatbelt_profile(
            self.caps, unix_sockets=["/tmp/mcp.sock"])
        self.assertIn("/tmp/mcp.sock", params.values())
        self.assertIn("(allow network-outbound (literal (param",
                      profile)

    def test_path_injection_impossible(self):
        # A path full of SBPL metacharacters stays a -D value.
        evil = '/tmp/x") (allow default) ;;'
        profile, params = seatbelt_profile(
            self.caps, extra_read=[evil])
        self.assertIn(evil, params.values())
        self.assertNotIn("(allow default)", profile)

    def test_argv_shape(self):
        cmd = seatbelt_argv(["ls", "src"], self.caps, {},
                            network_ports=[18080])
        self.assertEqual(cmd[0], "/usr/bin/sandbox-exec")
        self.assertEqual(cmd[1], "-p")
        self.assertTrue(any(a.startswith("-DP") for a in cmd))
        self.assertEqual(cmd[-3:], ["--", "ls", "src"])


class BackendSelectionTest(unittest.TestCase):
    def test_probe_false_off_darwin(self):
        if sys.platform != "darwin":
            self.assertFalse(_probe_seatbelt())
            self.assertFalse(available_backends()["seatbelt"])

    def test_darwin_no_silent_plain(self):
        # On macOS with seatbelt unavailable, best_runner must fail
        # closed rather than degrade to plain; explicit plain is
        # still honored.
        with mock.patch("mandgrid.isolation.sys") as fake_sys, \
                mock.patch("mandgrid.isolation.available_backends",
                           return_value={"bubblewrap": False,
                                         "seatbelt": False,
                                         "landlock": False,
                                         "plain": True}):
            fake_sys.platform = "darwin"
            with self.assertRaises(RuntimeError):
                best_runner()
            runner = best_runner(require="plain")
            self.assertEqual(runner.backend, "plain")

    def test_seatbelt_preferred_over_landlock(self):
        with mock.patch("mandgrid.isolation.available_backends",
                        return_value={"bubblewrap": False,
                                      "seatbelt": True,
                                      "landlock": True,
                                      "plain": True}):
            self.assertEqual(best_runner().backend, "seatbelt")


if __name__ == "__main__":
    unittest.main()
