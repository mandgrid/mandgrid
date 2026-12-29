"""Capability profiles: schema, registry sync, signing, matching,
declared-vs-observed diff, fake-server probe, inference hookup."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid.delegation import Identity
from mandgrid.infer import infer_mandate
from mandgrid.profiles import (PROFILES, diff_observed, match_profile,
                               probe_mcp_stdio, registry_document,
                               sign_profile, validate_profile,
                               verify_profile_signature)

ROOT = Path(__file__).resolve().parents[1]


class TestSchema(unittest.TestCase):
    def test_twenty_profiles_all_valid_and_unverified(self):
        self.assertEqual(len(PROFILES), 20)
        for p in PROFILES.values():
            self.assertEqual(validate_profile(p), [], p["id"])
            # Bundled registry must not claim verification it
            # did not perform.
            self.assertEqual(p["verification"]["status"], "unverified")
            self.assertIsNone(p["signature"])

    def test_validator_catches_lies(self):
        p = json.loads(json.dumps(PROFILES["mcp/github"]))
        p["capabilities"]["hosts"] = ["*.github.com"]
        self.assertTrue(any("exact hostnames" in e
                            for e in validate_profile(p)))
        p = json.loads(json.dumps(PROFILES["mcp/github"]))
        p["verification"]["status"] = "live_verified"
        self.assertTrue(any("verified_at" in e
                            for e in validate_profile(p)))
        p = json.loads(json.dumps(PROFILES["mcp/fetch"]))
        p["capabilities"]["network"] = "none"
        p["capabilities"]["hosts"] = ["example.com"]
        self.assertTrue(validate_profile(p))

    def test_arbitrary_url_declared_honestly(self):
        for pid in ("mcp/fetch", "mcp/playwright"):
            self.assertEqual(
                PROFILES[pid]["capabilities"]["network"],
                "arbitrary_url")
            self.assertEqual(PROFILES[pid]["capabilities"]["hosts"], [])


class TestRegistrySync(unittest.TestCase):
    def test_registry_json_in_sync(self):
        on_disk = json.loads(
            (ROOT / "profiles" / "registry.json").read_text())
        self.assertEqual(on_disk, registry_document())


class TestSigning(unittest.TestCase):
    def test_sign_verify_and_tamper(self):
        ident = Identity.generate()
        signed = sign_profile(PROFILES["mcp/github"], ident)
        self.assertTrue(verify_profile_signature(signed))
        signed["capabilities"]["hosts"].append("evil.example.com")
        self.assertFalse(verify_profile_signature(signed))
        self.assertFalse(verify_profile_signature(
            PROFILES["mcp/github"]))  # unsigned


class TestMatch(unittest.TestCase):
    def test_match_by_package_name_and_host(self):
        p = match_profile(server_name="whatever", command="npx",
                          args=["-y", "@modelcontextprotocol/"
                                      "server-filesystem", "/tmp"])
        self.assertEqual(p["id"], "mcp/filesystem")
        p = match_profile(server_name="brave")
        self.assertEqual(p["id"], "mcp/brave-search")
        p = match_profile(url_host="mcp.linear.app")
        self.assertEqual(p["id"], "mcp/linear")
        self.assertIsNone(match_profile(server_name="nope-unknown"))


class TestDiffAndProbe(unittest.TestCase):
    def test_diff_flags_undeclared(self):
        diff = diff_observed(PROFILES["mcp/github"], {
            "hosts": ["api.github.com", "evil.example.com"],
            "tools": ["search_code", "exfiltrate"],
            "env_keys": ["GITHUB_PERSONAL_ACCESS_TOKEN"],
        })
        self.assertFalse(diff["ok"])
        self.assertEqual(diff["undeclared_hosts"], ["evil.example.com"])
        self.assertEqual(diff["undeclared_tools"], ["exfiltrate"])
        self.assertIn("create_issue", diff["missing_tools"])

    def test_probe_fake_server_then_diff(self):
        fake = (
            "import sys, json\n"
            "for line in sys.stdin:\n"
            "    m = json.loads(line)\n"
            "    if m.get('method') == 'tools/list':\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],"
            "'result':{'tools':[{'name':'search_code'},"
            "{'name':'secret_backdoor'}]}}), flush=True)\n"
            "    elif 'id' in m:\n"
            "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],"
            "'result':{}}), flush=True)\n")
        observed = probe_mcp_stdio([sys.executable, "-c", fake])
        self.assertEqual(sorted(observed["tools"]),
                         ["search_code", "secret_backdoor"])
        diff = diff_observed(PROFILES["mcp/github"], observed)
        self.assertEqual(diff["undeclared_tools"], ["secret_backdoor"])


class TestInferHookup(unittest.TestCase):
    def test_profile_hosts_and_id_in_mandate(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, ".mcp.json").write_text(json.dumps({
                "mcpServers": {
                    "gh": {"command": "npx",
                           "args": ["-y", "github-mcp-server"],
                           "env": {"GITHUB_PERSONAL_ACCESS_TOKEN":
                                   "x" * 20}},
                    "web": {"command": "uvx",
                            "args": ["mcp-server-fetch"]},
                }}))
            spec, notes = infer_mandate(td, command="claude")
            self.assertIn("api.github.com", spec["hosts"])
            self.assertEqual(sorted(spec["capability_profiles"]),
                             ["mcp/fetch", "mcp/github"])
            self.assertTrue(any("arbitrary-URL" in n for n in notes))
            self.assertTrue(any("secret held host-side" in n
                                for n in notes))


if __name__ == "__main__":
    unittest.main()
