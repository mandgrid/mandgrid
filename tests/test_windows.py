"""Windows (MXC ProcessContainer) backend: config generation tests.

These run on Linux: they verify the generated MXC 1.0.0 JSON and
the command-line quoting, NOT kernel enforcement. Enforcement
can only be verified on a real Windows machine --
tools/windows_verify.py is that harness, and until it passes
there, windows is an unverified, generation-only backend.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid.isolation import (_probe_windows_mxc,
                                available_backends,
                                windows_command_line,
                                windows_mxc_config,
                                windows_mxc_json)
from mandgrid.kernel import compile_mandate


class WindowsMxcConfigTest(unittest.TestCase):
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
            "commands": {"cmd": {}},
        })

    def tearDown(self):
        self.td.cleanup()

    def config(self, **kw):
        return windows_mxc_config(self.caps, ["cmd", "/c", "dir"],
                                  **kw)

    def test_shape_and_deny_default(self):
        cfg = self.config()
        self.assertEqual(cfg["version"], "1.0.0")
        self.assertEqual(cfg["containment"], "processcontainer")
        self.assertEqual(cfg["network"]["egress"],
                         {"default": "deny"})
        self.assertEqual(cfg["network"]["ingress"],
                         {"default": "deny", "hostLoopback": "deny"})
        self.assertEqual(cfg["ui"], {"disable": True,
                                     "clipboard": "none",
                                     "injection": False})
        self.assertEqual(cfg["process"]["cwd"],
                         str(self.caps.workspace))
        # hosts are NOT encoded as CIDR rules (would widen
        # exact-host semantics); no proxy without a relay.
        self.assertNotIn("runtimeConfig", cfg)
        self.assertNotIn("api.example.com", json.dumps(cfg))

    def test_secret_denied_inside_broader_grant(self):
        cfg = self.config()
        fs = cfg["filesystem"]
        self.assertIn(str(self.root), fs["readwritePaths"])
        self.assertIn(str(self.root / "secrets"), fs["deniedPaths"])
        self.assertNotIn(str(self.root / "secrets"),
                         fs["readonlyPaths"] + fs["readwritePaths"])

    def test_protected_readonly_never_readwrite(self):
        cfg = self.config()
        fs = cfg["filesystem"]
        protected = str(self.root / ".github" / "workflows")
        self.assertIn(protected, fs["readonlyPaths"])
        self.assertNotIn(protected, fs["readwritePaths"])
        self.assertNotIn(protected, fs["deniedPaths"])

    def test_expose_secrets_drops_denied(self):
        cfg = self.config(expose_secrets=True)
        self.assertNotIn(str(self.root / "secrets"),
                         cfg["filesystem"]["deniedPaths"])

    def test_read_only_writes_moves_write_roots(self):
        cfg = self.config(read_only_writes=True)
        fs = cfg["filesystem"]
        self.assertEqual(fs["readwritePaths"], [])
        self.assertIn(str(self.root), fs["readonlyPaths"])
        # secret subtraction survives read-only mode
        self.assertIn(str(self.root / "secrets"), fs["deniedPaths"])

    def test_proxy_requires_peer_and_loopback(self):
        with self.assertRaises(ValueError):
            self.config(proxy_url="http://127.0.0.1:18080")
        with self.assertRaises(ValueError):
            self.config(proxy_url="http://evil.example.com:18080",
                        proxy_peer="MandgridRelay")
        cfg = self.config(proxy_url="http://127.0.0.1:18080",
                          proxy_peer="MandgridRelay")
        self.assertEqual(cfg["runtimeConfig"]["networkProxy"],
                         "http://127.0.0.1:18080")
        self.assertEqual(
            cfg["processContainer"]["network"]["allowedProxyPeer"],
            "MandgridRelay")
        self.assertEqual(cfg["network"]["egress"],
                         {"default": "deny"})
        self.assertEqual(cfg["network"]["ingress"]["hostLoopback"],
                         "deny")

    def test_env_systemroot_localappdata_enforced(self):
        cfg = self.config(env={"FOO": "bar"})
        env = dict(e.split("=", 1) for e in cfg["process"]["env"])
        self.assertEqual(env["SystemRoot"], r"C:\Windows")
        self.assertTrue(env["LOCALAPPDATA"])
        self.assertEqual(env["FOO"], "bar")
        with self.assertRaises(ValueError):
            self.config(env={"SystemRoot": ""})
        with self.assertRaises(ValueError):
            self.config(env={"BAD=KEY": "x"})

    def test_path_injection_impossible(self):
        evil = 'C:\\x", "deniedPaths": [], "evil": "'
        cfg = self.config(extra_read=[evil])
        parsed = json.loads(windows_mxc_json(
            self.caps, ["cmd"], extra_read=[evil]))
        self.assertIn(evil, parsed["filesystem"]["readonlyPaths"])
        self.assertNotIn("evil", parsed)
        self.assertIn(str(self.root / "secrets"),
                      parsed["filesystem"]["deniedPaths"])

    def test_command_line_quoting(self):
        self.assertEqual(windows_command_line(["cmd", "/c", "dir"]),
                         "cmd /c dir")
        # space + quote + trailing backslash stay one argument
        self.assertEqual(
            windows_command_line(["a b", 'x"y', "c:\\dir\\"]),
            '"a b" "x\\"y" c:\\dir\\')
        self.assertEqual(
            windows_command_line(["c:\\my dir\\"]),
            '"c:\\my dir\\\\"')
        self.assertEqual(windows_command_line([""]), '""')
        with self.assertRaises(ValueError):
            windows_command_line(["a\nb"])

    def test_tmp_dir_readwrite_and_appdata(self):
        cfg = self.config(tmp_dir=r"C:\Temp\mandgrid-xyz")
        self.assertIn(r"C:\Temp\mandgrid-xyz",
                      cfg["filesystem"]["readwritePaths"])
        env = dict(e.split("=", 1) for e in cfg["process"]["env"])
        self.assertEqual(env["LOCALAPPDATA"], r"C:\Temp\mandgrid-xyz")
        self.assertEqual(env["TEMP"], r"C:\Temp\mandgrid-xyz")


class WindowsProbeTest(unittest.TestCase):
    def test_probe_false_off_win32(self):
        if sys.platform != "win32":
            self.assertFalse(_probe_windows_mxc())
            self.assertFalse(available_backends()["windows"])


if __name__ == "__main__":
    unittest.main()
