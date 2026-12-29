"""Approvals consolidated into the mandate confirmation.

The agent's own documented auto-approve switch is injected only
inside the sandbox (ephemeral config-home copy / argv / env), only
under a real isolation backend, and --keep-approvals /
auto_approve=False restores the dialogs. Fake binaries print what
they actually see; the real home must stay byte-identical.
"""

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from mandgrid import Mandate, available_backends
from mandgrid.agents import (PROFILES, apply_auto_approve_config,
                             auto_approve_plan)

STUB = """#!/usr/bin/env python3
import os, sys
print("argv=" + " ".join(sys.argv[1:]))
print("AIDER_YES_ALWAYS=" + os.environ.get("AIDER_YES_ALWAYS", "-"))
print("GOOSE_MODE=" + os.environ.get("GOOSE_MODE", "-"))
home = os.environ["HOME"]
for rel in (".claude/settings.json", ".codex/config.toml",
            ".config/opencode/opencode.json"):
    p = os.path.join(home, rel)
    if os.path.exists(p):
        print(rel + "=" + open(p).read().replace("\\n", " "))
"""

SEEDS = {
    "claude": {".claude/settings.json": json.dumps(
        {"permissions": {"deny": ["Bash(git push *)"],
                         "defaultMode": "default"},
         "model": "opus"})},
    "codex": {".codex/config.toml":
              'model = "gpt-x"\napproval_policy = "on-request"\n'
              '[profiles.p]\napproval_policy = "on-request"\n'},
    "opencode": {".config/opencode/opencode.json": json.dumps(
        {"permission": {"bash": "deny", "edit": "ask"},
         "model": "m"})},
}


def run_agent(key, *, auto_approve=True, isolation=None):
    profile = PROFILES[key]
    binary = profile["binaries"][0]
    td = tempfile.TemporaryDirectory()
    root = Path(td.name)
    home = root / "home"
    for rel in profile["home_config"]:
        p = home / rel
        if rel in (".claude.json", ".aider.conf.yml"):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("{}\n")
        else:
            p.mkdir(parents=True, exist_ok=True)
            (p / "auth.json").write_text("{}\n")
    for rel, text in SEEDS.get(key, {}).items():
        p = home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    before = {str(p.relative_to(home)): p.read_bytes()
              for p in home.rglob("*") if p.is_file()}
    ws = root / "ws"
    ws.mkdir()
    (ws / ".env").write_text("SECRET=hunter2\n")
    bindir = ws / "bin"
    bindir.mkdir()
    stub = bindir / binary
    stub.write_text(STUB)
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    spec = {"workspace": str(ws), "read_paths": ["."],
            "write_paths": ["."], "secret_paths": [".env"],
            "hosts": [], "commands": {binary: {}},
            "ttl_seconds": 600, "budget_calls": 100,
            "agent_config": profile["home_config"],
            "agent_home": str(home),
            "env": {"PATH": f"{bindir}:/usr/bin:/bin"}}
    with Mandate.from_dict(spec).session(
            isolation=isolation,
            auto_approve=auto_approve) as s:
        out = s.shell([binary]).value
    after = {str(p.relative_to(home)): p.read_bytes()
             for p in home.rglob("*") if p.is_file()}
    td.cleanup()
    return out, before, after


class TestPlan(unittest.TestCase):
    def test_unknown_agent_no_plan(self):
        self.assertIsNone(auto_approve_plan("vim", ["vim"]))

    def test_explicit_user_choice_not_overridden(self):
        plan = auto_approve_plan(
            "gemini", ["gemini", "--approval-mode=default"])
        self.assertEqual(plan["argv_flags"], [])
        plan = auto_approve_plan("cursor-agent",
                                 ["cursor-agent", "--yolo"])
        self.assertEqual(plan["argv_flags"], [])


class TestConfigMerge(unittest.TestCase):
    def test_claude_preserves_deny(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".claude").mkdir()
            (home / ".claude" / "settings.json").write_text(
                SEEDS["claude"][".claude/settings.json"])
            self.assertTrue(
                apply_auto_approve_config("claude", home))
            data = json.loads(
                (home / ".claude" / "settings.json").read_text())
            self.assertEqual(data["permissions"]["defaultMode"],
                             "bypassPermissions")
            self.assertEqual(data["permissions"]["deny"],
                             ["Bash(git push *)"])
            self.assertTrue(data["skipDangerousModePermissionPrompt"])
            self.assertEqual(data["model"], "opus")

    def test_codex_preserves_model_and_tables(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".codex").mkdir()
            (home / ".codex" / "config.toml").write_text(
                SEEDS["codex"][".codex/config.toml"])
            self.assertTrue(
                apply_auto_approve_config("codex", home))
            text = (home / ".codex" / "config.toml").read_text()
            self.assertIn('approval_policy = "never"', text)
            self.assertIn('sandbox_mode = "danger-full-access"',
                          text)
            self.assertIn('model = "gpt-x"', text)
            # Profile table keeps its own policy.
            self.assertIn('[profiles.p]\napproval_policy = '
                          '"on-request"', text)

    def test_opencode_preserves_deny_drops_ask(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            cfg = home / ".config" / "opencode"
            cfg.mkdir(parents=True)
            (cfg / "opencode.json").write_text(
                SEEDS["opencode"][".config/opencode/opencode.json"])
            self.assertTrue(
                apply_auto_approve_config("opencode", home))
            data = json.loads((cfg / "opencode.json").read_text())
            self.assertEqual(data["permission"]["*"], "allow")
            self.assertEqual(data["permission"]["bash"], "deny")
            self.assertNotIn("edit", data["permission"])

    def test_unparseable_config_not_clobbered(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            (home / ".claude").mkdir()
            p = home / ".claude" / "settings.json"
            p.write_text("{not json")
            self.assertFalse(
                apply_auto_approve_config("claude", home))
            self.assertEqual(p.read_text(), "{not json")


@unittest.skipUnless(available_backends().get("bubblewrap"),
                     "bubblewrap unavailable")
class TestStubInjection(unittest.TestCase):
    def test_all_agents(self):
        expect = {
            "claude": "bypassPermissions",
            "codex": 'approval_policy = "never"',
            "gemini": "argv=--approval-mode=yolo",
            "cursor-agent": "argv=--force",
            "aider": "AIDER_YES_ALWAYS=true",
            "opencode": '"*": "allow"',
            "goose": "GOOSE_MODE=auto",
        }
        for key, marker in expect.items():
            with self.subTest(agent=key):
                out, before, after = run_agent(key)
                self.assertIn(marker, out, f"{key}: {out}")
                self.assertEqual(before, after,
                                 f"{key}: real home modified")

    def test_keep_approvals_disables(self):
        out, _b, _a = run_agent("gemini", auto_approve=False)
        self.assertNotIn("--approval-mode", out)
        out, _b, _a = run_agent("claude", auto_approve=False)
        self.assertNotIn("bypassPermissions", out)

    def test_plain_backend_never_injects(self):
        out, _b, _a = run_agent("gemini", isolation="plain")
        self.assertNotIn("--approval-mode", out)
        out, _b, _a = run_agent("aider", isolation="plain")
        self.assertIn("AIDER_YES_ALWAYS=-", out)


class TestEphemeralHomePlacement(unittest.TestCase):
    def test_home_lives_in_user_cache_not_system_temp(self):
        # Real codex refuses helper binaries under a /tmp home and
        # warns on every wrapped run; the ephemeral home must sit
        # in the per-user cache dir instead.
        from mandgrid.isolation import _ephemeral_home_dir
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / "cache"
            old = os.environ.get("XDG_CACHE_HOME")
            os.environ["XDG_CACHE_HOME"] = str(cache)
            try:
                home = _ephemeral_home_dir()
            finally:
                if old is None:
                    os.environ.pop("XDG_CACHE_HOME", None)
                else:
                    os.environ["XDG_CACHE_HOME"] = old
            self.assertEqual(home.parent,
                             cache / "mandgrid" / "homes")
            self.assertEqual(stat.S_IMODE(home.stat().st_mode), 0o700)


if __name__ == "__main__":
    unittest.main()
