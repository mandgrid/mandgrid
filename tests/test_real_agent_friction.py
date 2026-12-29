"""Real-agent verification friction (2026-12-29, live binaries).

Installing the real agents (Claude Code 2.1.358, Gemini CLI 0.74.1,
Cursor CLI 2026.12.23, Aider 0.86.2, OpenCode 1.19.6, Goose 1.64.0,
Codex 0.164.0-alpha.9) and running them through Mandgrid found:

1. Multi-file installs broke under the single-file agent bind:
   Gemini (npm bundle chunks), Cursor (sibling node), Aider (venv
   shebang). Fix: agent_install_root binds the install tree ro and
   symlinks the PATH entry to the real file.
2. Landlock launcher crashed on write grants that are files
   (expanded write roots), and OpenCode/Bun aborted without
   /proc/self/* runtime files.
3. Whole-file secret registration of agent config made ordinary
   config words/paths into blockers (a real ~/.claude.json project
   path containing "claude" refused `mandgrid run -- claude`).
   Fix: only credential-named values are registered from agent
   config; credential stores stay whole-file.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from mandgrid import Mandate, available_backends
from mandgrid.isolation import agent_install_root, bwrap_argv
from mandgrid.kernel import _credential_values, compile_mandate


def _spec(ws, binary):
    return {"workspace": str(ws), "read_paths": ["."],
            "write_paths": ["."], "secret_paths": [".env"],
            "hosts": [], "commands": {"agentx": {}, "cat": {}},
            "ttl_seconds": 600, "budget_calls": 100,
            "env": {"PATH": f"{binary.parent}:/usr/bin:/bin"},
            "agent_binary": str(binary)}


class InstallRootTest(unittest.TestCase):
    def test_npm_scoped_package(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "node_modules/@google/gemini-cli"
            entry = pkg / "bundle/gemini.js"
            entry.parent.mkdir(parents=True)
            entry.write_text("x")
            link = root / "node_modules/.bin/gemini"
            link.parent.mkdir(parents=True)
            link.symlink_to(entry)
            self.assertEqual(agent_install_root(link), pkg)

    def test_npm_unscoped_package(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg = root / "lib/node_modules/opencode-ai"
            entry = pkg / "bin/opencode.exe"
            entry.parent.mkdir(parents=True)
            entry.write_text("x")
            self.assertEqual(agent_install_root(entry), pkg)

    def test_venv_root(self):
        with tempfile.TemporaryDirectory() as td:
            venv = Path(td) / "venvs/aider-chat"
            entry = venv / "bin/aider"
            entry.parent.mkdir(parents=True)
            entry.write_text("x")
            (venv / "pyvenv.cfg").write_text("home = /usr\n")
            self.assertEqual(agent_install_root(entry), venv)

    def test_versioned_install_dir(self):
        with tempfile.TemporaryDirectory() as td:
            ver = Path(td) / "share/cursor-agent/versions/2026.12.23"
            entry = ver / "cursor-agent"
            ver.mkdir(parents=True)
            entry.write_text("x")
            self.assertEqual(agent_install_root(entry), ver)

    def test_single_file_bin_dir_not_bound(self):
        with tempfile.TemporaryDirectory() as td:
            entry = Path(td) / ".local/bin/goose"
            entry.parent.mkdir(parents=True)
            entry.write_text("x")
            self.assertIsNone(agent_install_root(entry))

    def test_multifile_agent_runs_in_bubblewrap(self):
        if not available_backends().get("bubblewrap"):
            self.skipTest("bubblewrap unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            (ws / ".env").write_text("hunter2-secret\n")
            pkg = root / "node_modules/@acme/agentx"
            (pkg / "bundle").mkdir(parents=True)
            (pkg / "bundle/chunk.txt").write_text("chunk-ok")
            entry = pkg / "bundle/agentx.js"
            entry.write_text(
                "#!/bin/sh\n"
                "d=$(dirname \"$(realpath \"$0\")\")\n"
                "cat \"$d/chunk.txt\"\n")
            entry.chmod(0o755)
            bindir = root / "node_modules/.bin"
            bindir.mkdir()
            link = bindir / "agentx"
            link.symlink_to(entry)
            spec = _spec(ws, link)
            spec["env"] = {"PATH": f"{bindir}:/usr/bin:/bin"}
            with Mandate.from_dict(spec).session(
                    isolation="bubblewrap") as s:
                out = s.shell(["agentx"]).value
                self.assertEqual(s.executor.last_returncode, 0)
                self.assertIn("chunk-ok", out)
                out = s.shell(["cat", ".env"]).value
                self.assertNotIn("hunter2", out)


class LandlockLauncherTest(unittest.TestCase):
    def test_write_grant_that_is_a_file(self):
        if not available_backends().get("landlock"):
            self.skipTest("landlock unavailable")
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "README.md"
            f.write_text("hi\n")
            launcher = Path(__file__).parent.parent / "src/mandgrid" \
                / "_landlock_exec.py"
            r = subprocess.run(
                [sys.executable, "-S", str(launcher),
                 "--read", td, "--write", str(f), "--",
                 "/bin/cat", str(f)],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("hi", r.stdout)


class CredentialRegistrationTest(unittest.TestCase):
    def test_credential_values_only(self):
        text = json.dumps({
            "projects": {"/home/u/claude-project": {"allowedTools": []}},
            "oauthAccount": {"accessToken": "sk-ant-oat01-abcdef123456"},
            "model": "claude-sonnet-4-5"})
        values = _credential_values(text)
        self.assertEqual(values, ["sk-ant-oat01-abcdef123456"])

    def test_toml_credential_values(self):
        text = 'model = "gpt-5-codex"\napi_key = "sk-abcdef123456"\n'
        self.assertEqual(_credential_values(text),
                         ["sk-abcdef123456"])

    def test_agent_config_path_does_not_block_agent_argv(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "claude-project"
            ws.mkdir()
            (ws / ".env").write_text("hunter2-secret\n")
            home = root / "home"
            home.mkdir()
            (home / ".claude.json").write_text(json.dumps({
                "projects": {str(ws): {}},
                "oauthAccount": {
                    "accessToken": "sk-ant-oat01-abcdef123456"}}))
            binary = root / "bin/claude"
            binary.parent.mkdir()
            binary.write_text("#!/bin/sh\necho claude-live\n")
            binary.chmod(0o755)
            spec = _spec(ws, binary)
            spec["commands"] = {"claude": {}}
            spec["agent_config"] = [".claude.json"]
            spec["agent_home"] = str(home)
            with Mandate.from_dict(spec).session(
                    isolation="bubblewrap"
                    if available_backends().get("bubblewrap")
                    else "plain") as s:
                out = s.shell(["claude"]).value
                self.assertIn("claude-live", out)
                # The credential value itself stays blocked in argv.
                with self.assertRaises(Exception):
                    s.shell(["claude", "sk-ant-oat01-abcdef123456"])


if __name__ == "__main__":
    unittest.main()
