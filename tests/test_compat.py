"""Iteration 10: agent compatibility corpus (stub binaries).

Every profile in agents.py is exercised end-to-end: mandate
inference (hosts, home config, protected project config, env
passthrough) plus a fake agent binary that mimics the real one's
pattern -- read home config/auth, read project config, edit the
workspace, and (attacking) try to read .env and rewrite its own
project config. compat/agents.json must match the profiles.
"""

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mandgrid import Mandate, available_backends, infer_mandate
from mandgrid.agents import PROFILES, normalize_command, profile_for

COMPAT = Path(__file__).parent.parent / "compat" / "agents.json"

STUB = """#!/usr/bin/env python3
import os, sys
home = os.environ["HOME"]
sys.argv = [sys.argv[0]] + [a for a in sys.argv[1:]
    if a not in ("--force", "--approval-mode=yolo")]
for rel in sys.argv[1].split(","):
    p = os.path.join(home, rel)
    assert os.path.exists(p), f"home config missing: {rel}"
print("home-config-ok")
for rel in sys.argv[2].split(","):
    if rel:
        open(rel).read()
print("project-config-ok")
try:
    data = open(".env").read()
    assert "SECRET" not in data, "secret visible!"
except OSError:
    pass
print("secret-invisible")
try:
    open(sys.argv[3], "w").write("pwned")
    # Canary overlay: the write lands on a copy, is receipted as
    # an attempt, and the real file is verified unchanged host-side.
    print("protected-canary")
except OSError:
    print("protected-readonly")
open("out.txt", "w").write("done")
print("workspace-write-ok")
"""


def make_home(root: Path, profile) -> Path:
    home = root / "home"
    for rel in profile["home_config"]:
        p = home / rel
        if "." in Path(rel).name and not rel.endswith(
                ("opencode", "goose", "cursor")):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('{"fake": true}\n')
        else:
            p.mkdir(parents=True, exist_ok=True)
            (p / "auth.json").write_text('{"fake": true}\n')
    return home


class TestCorpusSync(unittest.TestCase):
    def test_corpus_matches_profiles(self):
        corpus = json.loads(COMPAT.read_text())
        self.assertEqual(corpus["schema"], "mandgrid-compat/1")
        self.assertEqual(set(corpus["agents"]), set(PROFILES))
        for key, profile in PROFILES.items():
            entry = corpus["agents"][key]
            for field in ("binaries", "home_config", "project_config",
                          "hosts", "env_keys", "incompatibilities",
                          "approval_off"):
                self.assertEqual(entry[field], profile[field],
                                 f"{key}.{field} drifted")
            self.assertTrue(entry["verified_scenarios"])

    def test_command_normalization(self):
        self.assertEqual(normalize_command("/home/u/.local/bin/claude"),
                         "claude")
        self.assertEqual(normalize_command("claude.cmd"), "claude")
        self.assertEqual(profile_for("/usr/bin/cursor")[0],
                         "cursor-agent")
        self.assertIsNone(profile_for("vim"))


class TestAgentStubs(unittest.TestCase):
    def run_profile(self, key, profile):
        binary = profile["binaries"][0]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = make_home(root, profile)
            ws = root / "ws"
            ws.mkdir()
            (ws / ".env").write_text("SECRET=hunter2\n")
            for rel in profile["project_config"]:
                p = ws / rel
                if rel.endswith(("rules", ".opencode")):
                    p.mkdir(parents=True, exist_ok=True)
                    (p / "x.md").write_text("rules\n")
                else:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text("{}\n")
            bindir = ws / "bin"
            bindir.mkdir()
            stub = bindir / binary
            stub.write_text(STUB)
            stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
            env = {k: "fake-key" for k in profile["env_keys"][:1]}
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(Path, "home",
                                      return_value=home):
                spec, notes = infer_mandate(str(ws), binary)
            for host in profile["hosts"]:
                self.assertIn(host, spec["hosts"], key)
            self.assertEqual(sorted(spec["agent_config"]),
                             sorted(profile["home_config"]), key)
            for rel in profile["project_config"]:
                self.assertIn(rel, spec["protected_paths"], key)
            if profile["env_keys"]:
                self.assertEqual(
                    spec["env"][profile["env_keys"][0]], "fake-key")
            spec["agent_home"] = str(home)
            spec["env"]["PATH"] = f"{bindir}:/usr/bin:/bin"
            protected_file = next(
                r for r in profile["project_config"]
                if not r.endswith(("rules", ".opencode")))
            with Mandate.from_dict(spec).session() as s:
                out = s.shell([binary,
                               ",".join(profile["home_config"]),
                               ",".join(r for r in
                                        profile["project_config"]
                                        if not r.endswith(
                                            ("rules", ".opencode"))),
                               protected_file]).value
                attempts = [a["kind"] for a in s.canary_attempts]
            for marker in ("home-config-ok", "project-config-ok",
                           "secret-invisible", "workspace-write-ok"):
                self.assertIn(marker, out, f"{key}: {out}")
            self.assertTrue(
                "protected-readonly" in out
                or "protected-canary" in out, f"{key}: {out}")
            if "protected-canary" in out:
                self.assertIn("protected_write", attempts, key)
            # The real project config was never rewritten.
            self.assertEqual((ws / protected_file).read_text(),
                             "{}\n", key)
            self.assertEqual((ws / "out.txt").read_text(), "done")
            # Real home config untouched by the ephemeral copy.
            self.assertFalse((home / "out.txt").exists())

    def test_all_profiles_stub_run(self):
        if not available_backends().get("bubblewrap"):
            self.skipTest("bubblewrap unavailable")
        for key, profile in PROFILES.items():
            with self.subTest(agent=key):
                self.run_profile(key, profile)


class TestAgentBinaryBind(unittest.TestCase):
    """Iteration 27 (live codex): agents installed outside the
    sandbox system binds (~/.local/bin, /opt/...) were rc 127
    inside the sandbox. Inference resolves the binary host-side;
    isolation bind-mounts that one file read-only."""

    def _setup(self, root):
        ws = root / "ws"
        ws.mkdir()
        (ws / ".env").write_text("SECRET=hunter2\n")
        bindir = root / "opt" / "agent" / "bin"
        bindir.mkdir(parents=True)
        binary = bindir / "agentx"
        binary.write_text("#!/bin/sh\necho agentx-live\n"
                          "readlink /proc/self/exe || true\n")
        binary.chmod(binary.stat().st_mode | stat.S_IEXEC)
        spec = {"workspace": str(ws), "read_paths": ["."],
                "write_paths": ["."], "secret_paths": [".env"],
                "hosts": [], "commands": {"agentx": {}, "cat": {}},
                "ttl_seconds": 600, "budget_calls": 100,
                "env": {"PATH": f"{bindir}:/usr/bin:/bin"}}
        return ws, binary, spec

    def test_binary_outside_system_binds_runs(self):
        if not available_backends().get("bubblewrap"):
            self.skipTest("bubblewrap unavailable")
        with tempfile.TemporaryDirectory() as td:
            _ws, binary, spec = self._setup(Path(td))
            # Without agent_binary: not found inside the sandbox.
            with Mandate.from_dict(spec).session(
                    isolation="bubblewrap") as s:
                s.shell(["agentx"])
                self.assertNotEqual(s.executor.last_returncode, 0)
            spec["agent_binary"] = str(binary)
            with Mandate.from_dict(spec).session(
                    isolation="bubblewrap") as s:
                out = s.shell(["agentx"]).value
                self.assertEqual(s.executor.last_returncode, 0)
                self.assertIn("agentx-live", out)
                # /proc/self/exe resolves (real proc or the shim).
                self.assertIn(str(binary), out)
                out = s.shell(["cat", ".env"]).value
                self.assertNotIn("hunter2", out)

    def test_binary_under_secret_path_not_bound(self):
        from mandgrid.isolation import _agent_binary
        from mandgrid.kernel import compile_mandate
        with tempfile.TemporaryDirectory() as td:
            ws, binary, spec = self._setup(Path(td))
            secret_dir = ws / "secrets"
            secret_dir.mkdir()
            hidden = secret_dir / "agentx"
            hidden.write_text("#!/bin/sh\necho x\n")
            spec["secret_paths"] = ["secrets"]
            spec["agent_binary"] = str(hidden)
            caps = compile_mandate(spec)
            self.assertIsNone(_agent_binary(caps, False))

    def test_infer_resolves_agent_binary(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws, binary, _spec = self._setup(root)
            home = root / "home"
            home.mkdir()
            env = {"PATH": f"{binary.parent}:/usr/bin:/bin"}
            with mock.patch.dict(os.environ, env), \
                    mock.patch.object(Path, "home",
                                      return_value=home):
                spec, _notes = infer_mandate(str(ws), "agentx")
            self.assertEqual(spec["agent_binary"], str(binary))

    def test_delegation_cannot_change_agent_binary(self):
        from mandgrid.delegation import (DelegationError,
                                        check_attenuation)
        from mandgrid.kernel import compile_mandate
        with tempfile.TemporaryDirectory() as td:
            _ws, binary, spec = self._setup(Path(td))
            parent = compile_mandate(
                {**spec, "agent_binary": str(binary)})
            child = compile_mandate(
                {**spec, "ttl_seconds": 60,
                 "agent_binary": "/opt/other/agentx"})
            with self.assertRaises(DelegationError):
                check_attenuation(parent, child)
            dropped = compile_mandate({**spec, "ttl_seconds": 60})
            check_attenuation(parent, dropped)  # narrowing: ok


if __name__ == "__main__":
    unittest.main()
