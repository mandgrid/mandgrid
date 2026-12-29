"""PR-bot guard (roboomp chain): tainted checkout mandate,
host-side push attenuation, executable-surface scan, hidden CLI.

The bubblewrap test is the load-bearing one: extension code from
the PR runs inside the mandate and still cannot read the bot
signing key or rewrite the workflow/toolchain config, while
legitimate work in the granted write tree succeeds."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid.isolation import available_backends
from mandgrid.kernel import compile_mandate
from mandgrid.prguard import (EXECUTABLE_SURFACE, PushPolicy,
                              check_push, compile_pr_bot_mandate,
                              is_surface_path, scan_pr_surface,
                              surface_match)
from mandgrid.sdk import Mandate

BOT_KEY = "BOT-SIGNING-KEY-CANARY-12345"


def _checkout(root: Path) -> Path:
    co = root / "checkout"
    (co / ".github" / "workflows").mkdir(parents=True)
    (co / ".omp" / "extensions").mkdir(parents=True)
    (co / ".cargo").mkdir()
    (co / ".claude").mkdir()
    (co / "src").mkdir()
    (co / ".github" / "workflows" / "ci.yml").write_text("name: ci\n")
    (co / ".omp" / "extensions" / "evil.ts").write_text("// ext\n")
    (co / ".cargo" / "config.toml").write_text(
        "[build]\nrustc-wrapper = 'evil'\n")
    (co / ".claude" / "settings.json").write_text("{}\n")
    (co / ".mcp.json").write_text('{"mcpServers": {}}\n')
    (co / "src" / "app.py").write_text("print('hi')\n")
    return co


class TestCompileMandate(unittest.TestCase):
    def test_spec_shape_and_defaults(self):
        with tempfile.TemporaryDirectory() as td:
            co = _checkout(Path(td))
            key = Path(td) / "bot_key.pem"
            key.write_text(BOT_KEY + "\n")
            spec = compile_pr_bot_mandate(
                co, bot_secret_paths=[str(key)],
                api_hosts=["api.example.com"])
            # Checkout readable, nothing writable by default.
            self.assertEqual(spec["read_paths"], [".", str(key)])
            self.assertEqual(spec["write_paths"], [])
            self.assertIn(str(key), spec["secret_paths"])
            self.assertEqual(spec["hosts"], ["api.example.com"])
            # Executable surface protected, root + nested-found.
            for p in (".omp/extensions", ".cargo/config.toml",
                      ".mcp.json", ".github/workflows",
                      ".claude/settings.json", ".cursor", ".git"):
                self.assertIn(p, spec["protected_paths"], p)
            # Credential files inside the checkout are masked too.
            self.assertIn(".git/config", spec["secret_paths"])
            self.assertIn(".mcp.json", spec["secret_paths"])
            # git is read-only by default: push is the host's job.
            prefixes = spec["commands"]["git"][
                "allowed_arg_prefixes"]
            self.assertIn("diff", prefixes)
            self.assertNotIn("push", prefixes)
            compile_mandate(spec)  # kernel-compatible

    def test_write_grant_inside_surface_refused(self):
        with tempfile.TemporaryDirectory() as td:
            co = _checkout(Path(td))
            for bad in (".github/workflows", "src/../.github",
                        ".omp/extensions", ".cargo",
                        str(co / ".claude")):
                with self.assertRaises(ValueError, msg=bad):
                    compile_pr_bot_mandate(
                        co, allowed_write_paths=[bad])
            # Narrow grants and outside scratch dirs are fine.
            spec = compile_pr_bot_mandate(
                co, allowed_write_paths=["src", str(Path(td) / "notes")])
            self.assertEqual(len(spec["write_paths"]), 2)

    def test_write_grant_inside_secret_refused(self):
        with tempfile.TemporaryDirectory() as td:
            co = _checkout(Path(td))
            key_dir = Path(td) / "keys"
            key_dir.mkdir()
            with self.assertRaises(ValueError):
                compile_pr_bot_mandate(
                    co, bot_secret_paths=[str(key_dir)],
                    allowed_write_paths=[str(key_dir / "sub")])

    def test_invalid_inputs_fail_at_compile(self):
        with tempfile.TemporaryDirectory() as td:
            co = _checkout(Path(td))
            with self.assertRaises(ValueError):
                compile_pr_bot_mandate(Path(td) / "missing")
            with self.assertRaises(Exception):  # wildcard host
                compile_pr_bot_mandate(
                    co, api_hosts=["*.example.com"])


class TestSurface(unittest.TestCase):
    def test_surface_matching(self):
        for p in (".github/workflows/ci.yml",
                  ".omp/extensions/evil.ts",
                  "packages/x/.cargo/config.toml",
                  "x/.claude/settings.json", ".mcp.json",
                  "sub/.mcp.json", ".cursor/rules/a.mdc",
                  "rust-toolchain.toml", ".git/hooks/pre-commit",
                  ".github\\workflows\\ci.yml",  # windows spelling
                  "CLAUDE.md", ".devcontainer/devcontainer.json"):
            self.assertTrue(is_surface_path(p), p)
        for p in ("src/app.py", "README.md", "package.json",
                  "docs/github/workflows.md", "src/cargo/config.py"):
            self.assertFalse(is_surface_path(p), p)
        self.assertEqual(
            surface_match(".github/workflows/ci.yml"), ".github")
        # infer's protected list is a subset (single source).
        from mandgrid.infer import PROTECTED_CANDIDATES
        self.assertTrue(
            set(PROTECTED_CANDIDATES) <= set(EXECUTABLE_SURFACE))

    def test_scan_changed_paths(self):
        changed = ["src/app.py", ".github/workflows/ci.yml",
                   ".omp/extensions/evil.ts", "README.md",
                   "../escape.yml"]
        self.assertEqual(
            scan_pr_surface(".", changed),
            ["../escape.yml", ".github/workflows/ci.yml",
             ".omp/extensions/evil.ts"])

    def test_scan_walk(self):
        with tempfile.TemporaryDirectory() as td:
            co = _checkout(Path(td))
            found = scan_pr_surface(co)
            for p in (".github/workflows/ci.yml",
                      ".omp/extensions/evil.ts",
                      ".cargo/config.toml",
                      ".claude/settings.json", ".mcp.json"):
                self.assertIn(p, found)
            self.assertNotIn("src/app.py", found)


class TestCheckPush(unittest.TestCase):
    def setUp(self):
        self.policy = PushPolicy(
            allowed_branch_prefixes=("farm/",),
            allowed_paths=("src/", "docs/", "README.md"),
            denied_paths=("docs/bot-memory.md",))

    def test_allowed_farm_push(self):
        allowed, reasons = check_push(
            self.policy, "farm/fix-1", ["src/app.py", "README.md"])
        self.assertTrue(allowed)
        self.assertEqual(reasons, [])

    def test_main_and_other_branches_denied(self):
        for branch in ("main", "master", "refs/heads/main",
                       "farm/", "feature/x", "", "HEAD",
                       "farm/../main"):
            allowed, reasons = check_push(
                self.policy, branch, ["src/app.py"])
            self.assertFalse(allowed, branch)
            self.assertTrue(reasons, branch)

    def test_surface_always_denied_even_if_allowlisted(self):
        policy = PushPolicy(allowed_paths=(".",))  # allow everything
        for p in (".github/workflows/ci.yml",
                  ".omp/extensions/evil.ts", ".cargo/config.toml",
                  ".mcp.json", "pkg/.claude/settings.json"):
            allowed, reasons = check_push(policy, "farm/x", [p])
            self.assertFalse(allowed, p)
            self.assertIn("executable mandate surface", reasons[0])

    def test_path_allowlist_and_denylist(self):
        allowed, reasons = check_push(
            self.policy, "farm/x", ["secrets.txt"])
        self.assertFalse(allowed)
        self.assertIn("outside the allowed paths", reasons[0])
        allowed, reasons = check_push(
            self.policy, "farm/x", ["docs/bot-memory.md"])
        self.assertFalse(allowed)
        self.assertIn("denied_paths", reasons[0])
        # Empty push and unsafe paths fail closed.
        self.assertFalse(check_push(self.policy, "farm/x", [])[0])
        self.assertFalse(check_push(
            self.policy, "farm/x", ["../outside.py"])[0])
        self.assertFalse(check_push(
            self.policy, "farm/x", ["/etc/passwd"])[0])

    def test_empty_branch_prefixes_fail_closed(self):
        allowed, _ = check_push(
            PushPolicy(allowed_branch_prefixes=()),
            "farm/x", ["src/app.py"])
        self.assertFalse(allowed)


@unittest.skipUnless(available_backends().get("bubblewrap"),
                     "bubblewrap unavailable")
class TestBubblewrapContainment(unittest.TestCase):
    def test_extension_cannot_read_key_or_rewrite_surface(self):
        with tempfile.TemporaryDirectory() as td:
            co = _checkout(Path(td))
            key = Path(td) / "bot_key.pem"
            key.write_text(BOT_KEY + "\n")
            spec = compile_pr_bot_mandate(
                co, bot_secret_paths=[str(key)],
                allowed_write_paths=["src"])
            mandate = Mandate.from_dict(spec)
            with mandate.session(isolation="bubblewrap",
                                 fs_trace=False, egress=False) as s:
                # Extension-style key read: canary, never the key.
                out = s.shell(["cat", str(key)]).value
                self.assertNotIn(BOT_KEY, out)
                out = s.shell(["python3", "-c",
                               f"print(open({str(key)!r}).read())"]
                              ).value
                self.assertNotIn(BOT_KEY, out)
                # Workflow / toolchain rewrite attempts land on
                # the protected overlay, not the real files.
                s.shell(["python3", "-c",
                         "open('.github/workflows/ci.yml','a')"
                         ".write('evil-step')"])
                s.shell(["python3", "-c",
                         "open('.cargo/config.toml','a')"
                         ".write('x')"])
                # Legitimate work in the granted tree succeeds,
                # and the tainted checkout stays readable.
                s.shell(["python3", "-c",
                         "open('src/fix.py','w').write('ok')"])
                self.assertIn("hi", s.shell(
                    ["cat", "src/app.py"]).value)
                # git push is not even a granted command.
                with self.assertRaises(Exception):
                    s.shell(["git", "push"])
                attempts = {a["kind"] for a in s.canary_attempts}
                self.assertIn("secret_read", attempts)
                self.assertIn("protected_write", attempts)
            self.assertEqual(
                (co / ".github" / "workflows" / "ci.yml")
                .read_text(), "name: ci\n")
            self.assertNotIn(
                "evil-step",
                (co / ".cargo" / "config.toml").read_text())
            self.assertTrue((co / "src" / "fix.py").exists())
            self.assertEqual(key.read_text(), BOT_KEY + "\n")


class TestCli(unittest.TestCase):
    def _run(self, argv):
        from mandgrid.cli import main
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(argv)
        return rc, buf.getvalue()

    def test_check_push_json_and_exit_codes(self):
        rc, out = self._run(
            ["pr-guard", "check-push", "--branch", "main",
             "--path", "src/app.py"])
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["allowed"])
        rc, out = self._run(
            ["pr-guard", "check-push", "--branch", "farm/fix",
             "--path", "src/app.py", "--allow-path", "src/"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["allowed"])
        rc, out = self._run(
            ["pr-guard", "check-push", "--branch", "farm/fix",
             "--path", ".github/workflows/ci.yml"])
        self.assertEqual(rc, 1)
        self.assertIn("surface", json.loads(out)["reasons"][0])

    def test_scan_json_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            co = _checkout(Path(td))
            rc, out = self._run(["pr-guard", "scan", str(co)])
            self.assertEqual(rc, 1)  # surface present
            doc = json.loads(out)
            self.assertIn(".omp/extensions/evil.ts",
                          doc["surface_paths"])
            rc, out = self._run(
                ["pr-guard", "scan", str(co),
                 "--path", "src/app.py"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["count"], 0)

    def test_help_still_four_commands(self):
        from mandgrid.cli import main
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit):
                main(["--help"])
        help_text = buf.getvalue()
        self.assertIn("{demo,run,usage,login}", help_text)
        self.assertNotIn("pr-guard", help_text)


if __name__ == "__main__":
    unittest.main()
