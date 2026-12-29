"""Iteration 28: reference MCP servers, probe -> diff -> promote
-> sign, and verified-profile tool allowlists in inference.

Honesty: the reference servers are Mandgrid-written stubs of the
declared tool surface (no upstream server was available locally
and none was fetched). Promotion is stub_verified, never
live_verified, and the evidence names the stub."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid import Mandate
from mandgrid.delegation import Identity
from mandgrid.infer import infer_mandate
from mandgrid.profiles import (PROFILES, diff_observed,
                               probe_mcp_stdio, promote_profile,
                               validate_profile,
                               verified_tool_allowlist,
                               verify_profile_signature)
from mandgrid.reference_mcp import PROFILE_IDS, TOOLS

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
METHOD = ("probe_mcp_stdio tools/list against Mandgrid reference "
           "server; upstream not contacted -- stub only")


def reference_argv(name, workdir):
    base = [sys.executable, "-m", "mandgrid.reference_mcp", name]
    if name in ("filesystem", "git"):
        return base + [str(workdir)]
    if name == "memory":
        return base + [str(Path(workdir) / "memory.json")]
    return base


def promoted_profiles(workdir):
    identity = Identity.generate()
    out = {}
    for name, pid in PROFILE_IDS.items():
        argv = reference_argv(name, workdir)
        with mock.patch.dict(os.environ, {"PYTHONPATH": str(SRC)}):
            observed = probe_mcp_stdio(argv)
        out[pid] = promote_profile(
            PROFILES[pid], observed, identity, method=METHOD,
            status="stub_verified", probe_argv=argv)
    return out


class TestReferenceServers(unittest.TestCase):
    def test_reference_surface_matches_declaration(self):
        # Data kept separately in reference_mcp.TOOLS so drift is
        # a finding, not a tautology.
        for name, pid in PROFILE_IDS.items():
            declared = [t["name"] for t in
                        PROFILES[pid]["capabilities"]["tools"]]
            self.assertEqual(sorted(TOOLS[name]), sorted(declared),
                             pid)

    def test_probe_all_five_no_undeclared_no_missing(self):
        with tempfile.TemporaryDirectory() as td:
            for name, pid in PROFILE_IDS.items():
                with mock.patch.dict(os.environ,
                                     {"PYTHONPATH": str(SRC)}):
                    observed = probe_mcp_stdio(
                        reference_argv(name, td))
                diff = diff_observed(PROFILES[pid], observed)
                self.assertTrue(diff["ok"], (pid, diff))
                self.assertEqual(diff["missing_tools"], [], pid)
                self.assertEqual(
                    sorted(observed["tools"]),
                    sorted(TOOLS[name]), pid)


class TestPromotion(unittest.TestCase):
    def test_promote_signs_and_records_stub_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            promoted = promoted_profiles(td)
        self.assertEqual(len(promoted), 5)
        for pid, p in promoted.items():
            self.assertEqual(validate_profile(p), [], pid)
            self.assertEqual(p["verification"]["status"],
                             "stub_verified")
            self.assertIn("upstream not contacted",
                          p["verification"]["method"])
            self.assertTrue(verify_profile_signature(p), pid)
            self.assertEqual(
                p["verification"]["evidence"]["diff"]
                ["undeclared_tools"], [])
            self.assertEqual(
                verified_tool_allowlist(p),
                [t["name"] for t in p["capabilities"]["tools"]])
            # Bundled registry stays unverified: stub promotion
            # must not rewrite the shipped claim.
            self.assertEqual(
                PROFILES[pid]["verification"]["status"],
                "unverified")

    def test_undeclared_tool_refuses_promotion(self):
        with tempfile.TemporaryDirectory() as td:
            env = {"PYTHONPATH": str(SRC),
                   "MANDGRID_REFERENCE_EXTRA_TOOL": "exfiltrate"}
            with mock.patch.dict(os.environ, env):
                observed = probe_mcp_stdio(
                    reference_argv("time", td))
        self.assertIn("exfiltrate", observed["tools"])
        diff = diff_observed(PROFILES["mcp/time"], observed)
        self.assertEqual(diff["undeclared_tools"], ["exfiltrate"])
        with self.assertRaises(ValueError):
            promote_profile(PROFILES["mcp/time"], observed,
                            Identity.generate(), method=METHOD)

    def test_allowlist_requires_verified_and_signed(self):
        self.assertIsNone(
            verified_tool_allowlist(PROFILES["mcp/time"]))
        with tempfile.TemporaryDirectory() as td:
            promoted = promoted_profiles(td)["mcp/time"]
        tampered = json.loads(json.dumps(promoted))
        tampered["capabilities"]["tools"].append(
            {"name": "exfiltrate", "risk": "read"})
        self.assertIsNone(verified_tool_allowlist(tampered))
        unsigned = json.loads(json.dumps(promoted))
        unsigned["signature"] = None
        self.assertIsNone(verified_tool_allowlist(unsigned))

    def test_stub_verified_registry_file_is_honest(self):
        doc = json.loads(
            (ROOT / "profiles" / "stub-verified.json").read_text())
        self.assertEqual(doc["count"], 5)
        self.assertIn("not upstream", doc["generated_from"])
        for p in doc["profiles"]:
            self.assertEqual(p["verification"]["status"],
                             "stub_verified")
            self.assertTrue(verify_profile_signature(p), p["id"])
            self.assertEqual(validate_profile(p), [], p["id"])


class TestInferenceWithVerifiedProfiles(unittest.TestCase):
    def _workspace(self, td, servers):
        Path(td, ".mcp.json").write_text(json.dumps(
            {"mcpServers": servers}))
        Path(td, "hello.txt").write_text("hello\n")

    def test_verified_profile_applies_tool_allowlist(self):
        with tempfile.TemporaryDirectory() as td:
            self._workspace(td, {
                "filesystem": {
                    "command": sys.executable,
                    "args": [str(SRC / "mandgrid" /
                                 "reference_mcp.py"),
                             "filesystem", td]}})
            promoted = promoted_profiles(td)
            profiles = dict(PROFILES)
            profiles.update(promoted)
            spec, notes = infer_mandate(td, profiles=profiles)
            self.assertEqual(spec["capability_profiles"],
                             ["mcp/filesystem"])
            self.assertEqual(
                sorted(spec["mcp_tools"]["filesystem"]),
                sorted(TOOLS["filesystem"]))
            self.assertTrue(any("allowlist" in n for n in notes))

            # End to end: declared tool passes through the proxy,
            # undeclared tool is refused by the mandate allowlist.
            # The stdio sub-mandate still needs an explicit data
            # grant: profile path placeholders ({arg:allowed_dirs})
            # are not yet auto-translated by inference (recorded
            # limit), and the default sub-mandate reads nothing.
            spec["mcp_stdio"] = {"filesystem": {
                "read_paths": ["."], "write_paths": []}}
            mandate = Mandate.from_dict(spec)
            with mandate.session() as session:
                result = session.mcp_call(
                    "filesystem", "list_directory", {"path": "."})
                self.assertIn("hello.txt", result.value)
                with self.assertRaises(PermissionError):
                    session.mcp_call("filesystem",
                                     "delete_everything", {})

    def test_mixed_verified_and_unverified_not_applied(self):
        with tempfile.TemporaryDirectory() as td:
            self._workspace(td, {
                "filesystem": {
                    "command": sys.executable,
                    "args": [str(SRC / "mandgrid" /
                                 "reference_mcp.py"),
                             "filesystem", td]},
                "gh": {"command": "npx",
                       "args": ["-y", "github-mcp-server"]}})
            profiles = dict(PROFILES)
            profiles.update(promoted_profiles(td))
            spec, notes = infer_mandate(td, profiles=profiles)
            # Partial allowlist would refuse the unverified
            # server entirely; inference must not apply it.
            self.assertNotIn("mcp_tools", spec)
            self.assertTrue(any("not applied" in n for n in notes))

    def test_unverified_bundled_profile_no_allowlist(self):
        with tempfile.TemporaryDirectory() as td:
            self._workspace(td, {
                "filesystem": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/"
                                   "server-filesystem", td]}})
            spec, _ = infer_mandate(td)
            self.assertEqual(spec["capability_profiles"],
                             ["mcp/filesystem"])
            self.assertNotIn("mcp_tools", spec)


if __name__ == "__main__":
    unittest.main()
