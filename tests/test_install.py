"""Iteration 23: install friction zero.

Install script shape + dry-run, PyPI metadata consistency, and the
error-message audit: every main failure path must end with a
concrete next step and never leak a traceback to a first-run user.
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import mandgrid
from mandgrid import available_backends
from mandgrid.cli import _refusal_help, main

ROOT = Path(__file__).resolve().parent.parent


def run_cli(argv, cwd="."):
    old = os.getcwd()
    os.chdir(cwd)
    out, err = io.StringIO(), io.StringIO()
    try:
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(argv)
    finally:
        os.chdir(old)
    return rc, out.getvalue(), err.getvalue()


def make_project(root: Path) -> Path:
    (root / ".git").mkdir()
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("print('hi')\n")
    (root / ".env").write_text("SECRET=fixture\n")
    return root


class TestInstallScript(unittest.TestCase):
    def test_script_exists_executable_and_safe_shape(self):
        script = ROOT / "install.sh"
        self.assertTrue(script.exists())
        self.assertTrue(os.access(script, os.X_OK))
        text = script.read_text()
        self.assertTrue(text.startswith("#!/bin/sh"))
        self.assertIn("set -eu", text)
        # OS/arch + Python + dependency checks with fix hints.
        for needle in ("uname -s", "uname -m", "3, 10",
                       "bubblewrap", "socat", "sandbox-exec",
                       "MANDGRID_WHEEL", "MANDGRID_DRY_RUN",
                       "pipx", "uv tool install", "-m venv",
                       "mandgrid demo", "mandgrid run -- claude"):
            self.assertIn(needle, text)
        # Never runs sudo itself; sudo only appears inside hints.
        for line in text.splitlines():
            self.assertFalse(line.strip().startswith("sudo "),
                             f"installer must not run sudo: {line}")

    def test_dry_run_installs_nothing_and_prints_plan(self):
        with tempfile.TemporaryDirectory() as td:
            wheel = Path(td) / "mandgrid-0.2.0-py3-none-any.whl"
            wheel.write_bytes(b"not a real wheel; dry-run only")
            env = dict(os.environ, HOME=td,
                       MANDGRID_WHEEL=str(wheel),
                       MANDGRID_INSTALL_METHOD="venv")
            proc = subprocess.run(
                ["sh", str(ROOT / "install.sh"), "--dry-run"],
                capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("Dry run: nothing installed", proc.stdout)
            self.assertIn("Python:", proc.stdout)
            self.assertIn("via venv", proc.stdout)
            self.assertFalse(
                (Path(td) / ".local/share/mandgrid").exists())

    def test_help_and_unknown_flag(self):
        proc = subprocess.run(
            ["sh", str(ROOT / "install.sh"), "--help"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("MANDGRID_WHEEL", proc.stdout)
        proc = subprocess.run(
            ["sh", str(ROOT / "install.sh"), "--bogus"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--help", proc.stderr)

    def test_missing_wheel_explains_next_step(self):
        env = dict(os.environ, MANDGRID_WHEEL="/nonexistent/x.whl")
        proc = subprocess.run(
            ["sh", str(ROOT / "install.sh"), "--dry-run"],
            capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("does not exist", proc.stderr)
        self.assertIn("RELEASING", proc.stderr)


class TestPackageMetadata(unittest.TestCase):
    def test_pyproject_version_matches_package(self):
        if tomllib is None:
            self.skipTest("tomllib needs Python 3.11+; metadata "
                          "shape is covered by release_check")
        data = tomllib.loads((ROOT / "pyproject.toml").read_text())
        proj = data["project"]
        self.assertEqual(proj["name"], "mandgrid")
        self.assertEqual(proj["version"], mandgrid.__version__)
        self.assertEqual(proj["dependencies"], [])
        self.assertEqual(proj["readme"]["content-type"],
                         "text/markdown")
        self.assertIn("Apache", proj["license"]["text"])
        self.assertEqual(
            data["project"]["scripts"]["mandgrid"],
            "mandgrid.cli:main")
        urls = proj["urls"]
        self.assertIn("mandgrid.orbitalwake.ai", urls["Homepage"])
        self.assertIn("github.com/mandgrid/mandgrid",
                      urls["Repository"])

    def test_manifest_ships_installer_and_docs(self):
        manifest = (ROOT / "MANIFEST.in").read_text()
        for needle in ("install.sh", "README.md", "LICENSE",
                       "graft docs", "graft compat",
                       "graft profiles", "graft examples",
                       "graft tools", "graft tests",
                       "prune .mandgrid"):
            self.assertIn(needle, manifest)
        self.assertTrue((ROOT / "docs/RELEASING.md").exists())

    def test_release_check_metadata_validation(self):
        sys.path.insert(0, str(ROOT / "tools"))
        try:
            import release_check
        finally:
            sys.path.pop(0)
        problems = []
        release_check.check_metadata(
            "Metadata-Version: 2.1\nName: mandgrid\n"
            f"Version: {mandgrid.__version__}\n"
            "Summary: x\nRequires-Python: >=3.10\n"
            "Description-Content-Type: text/markdown\n"
            "License: Apache-2.0\n"
            "Project-URL: Homepage, "
            "https://mandgrid.orbitalwake.ai/\n\n"
            "mandgrid demo\n",
            where="test", version=mandgrid.__version__,
            problems=problems)
        self.assertEqual(problems, [])
        problems = []
        release_check.check_metadata(
            "Name: wrong\nVersion: 0.0.1\n\nTODO\n",
            where="test", version=mandgrid.__version__,
            problems=problems)
        self.assertGreaterEqual(len(problems), 4)


class TestCliSurface(unittest.TestCase):
    def test_version_flag(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(f"mandgrid {mandgrid.__version__}",
                      out.getvalue())

    def test_help_shows_four_commands_only(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        text = out.getvalue()
        for cmd in ("demo", "run", "usage", "login"):
            self.assertIn(cmd, text)
        for hidden in ("hosted-serve", "conformance", "bench",
                       "tighten"):
            self.assertNotIn(hidden, text)
        self.assertIn("mandgrid demo", text)  # epilog next step


class TestErrorMessages(unittest.TestCase):
    """Each failure: rc=2, no traceback, concrete next step."""

    def assert_friendly(self, rc, err, *needles):
        self.assertEqual(rc, 2, err)
        self.assertNotIn("Traceback", err)
        for needle in needles:
            self.assertIn(needle, err)

    def test_run_without_command(self):
        rc, _, err = run_cli(["run"])
        self.assert_friendly(rc, err, "mandgrid run -- claude",
                             "mandgrid demo")

    def test_missing_mandate_file(self):
        rc, _, err = run_cli(
            ["run", "--mandate", "/nonexistent/mandate.json",
             "--", "ls"])
        self.assert_friendly(rc, err, "not found", "omit --mandate")

    def test_mandate_file_not_json(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "mandate.json"
            bad.write_text("not json\n")
            rc, _, err = run_cli(
                ["run", "--mandate", str(bad), "--", "ls"], td)
            self.assert_friendly(rc, err, "not valid JSON",
                                 "line 1", "re-infer")

    def test_mandate_file_not_object(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "mandate.json"
            bad.write_text("[1, 2]\n")
            rc, _, err = run_cli(
                ["run", "--mandate", str(bad), "--", "ls"], td)
            self.assert_friendly(rc, err, "JSON object")

    def test_invalid_mandate_wildcard_host(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            spec = {"workspace": str(root), "read_paths": ["."],
                    "write_paths": [], "secret_paths": [".env"],
                    "hosts": ["*.evil.example"],
                    "commands": {"ls": {}}}
            mandate = Path(td) / "mandate.json"
            mandate.write_text(json.dumps(spec))
            rc, _, err = run_cli(
                ["run", "--mandate", str(mandate), "--no-tty",
                 "--", "ls", "src"], td)
            self.assert_friendly(rc, err, "invalid mandate",
                                 "re-infer")

    def test_unavailable_isolation_backend(self):
        if available_backends().get("seatbelt"):
            self.skipTest("seatbelt available on this machine")
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            rc, _, err = run_cli(
                ["run", "--yes", "--no-tty", "--isolation",
                 "seatbelt", "--", "ls", "src"], root)
            self.assert_friendly(rc, err, "mandgrid isolation",
                                 "bubblewrap")

    def test_corrupt_usage_log(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            store = root / ".mandgrid"
            store.mkdir()
            (store / "usage.jsonl").write_text("not json\n")
            rc, _, err = run_cli(["usage"], root)
            self.assert_friendly(rc, err, "unreadable",
                                 "mandgrid usage")

    def test_tighten_without_mandate(self):
        with tempfile.TemporaryDirectory() as td:
            rc, _, err = run_cli(["tighten"], td)
            self.assert_friendly(rc, err, "mandgrid run")

    def test_conformance_missing_spec_dir(self):
        rc, _, err = run_cli(["conformance", "/nonexistent/spec"])
        self.assert_friendly(rc, err, "schemas/",
                             "conformance/vectors.json")

    def test_init_not_a_directory(self):
        rc, _, err = run_cli(["init", "/nonexistent/project"])
        self.assert_friendly(rc, err, "not a directory",
                             "mandgrid init")

    def test_refusal_help_always_has_next_action(self):
        cases = [
            "shell refused: command 'x' is not in the mandate "
            "allowlist",
            "shell refused: path argument '/etc/passwd' escapes "
            "capability roots",
            "shell refused: budget exhausted",
            "shell refused: mandate expired",
            "shell refused: something entirely new",
        ]
        for reason in cases:
            text = _refusal_help(Exception(reason), ["x"])
            self.assertIn("Nothing executed", text)
            # At least one indented next-action line beyond the
            # reason + nothing-executed lines.
            self.assertGreaterEqual(len(text.splitlines()), 3,
                                    reason)


class TestCommandStderr(unittest.TestCase):
    def test_command_stderr_is_surfaced(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            rc, out, err = run_cli(
                ["run", "--yes", "--no-tty", "--", "ls",
                 "src/nope.txt"], root)
            self.assertNotEqual(rc, 0)
            self.assertIn("nope.txt", err)
            self.assertNotIn("Traceback", err)

    def test_missing_binary_127_hint(self):
        if not available_backends().get("bubblewrap"):
            self.skipTest("bubblewrap unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            spec = {"workspace": str(root), "read_paths": ["."],
                    "write_paths": [], "secret_paths": [".env"],
                    "hosts": [],
                    "commands": {"definitely-not-a-real-binary": {}}}
            mandate = Path(td) / "mandate.json"
            mandate.write_text(json.dumps(spec))
            rc, _, err = run_cli(
                ["run", "--mandate", str(mandate), "--no-tty",
                 "--", "definitely-not-a-real-binary"], td)
            self.assertEqual(rc, 127, err)
            self.assertIn("not found inside the sandbox", err)
            self.assertIn("command -v", err)


if __name__ == "__main__":
    unittest.main()
