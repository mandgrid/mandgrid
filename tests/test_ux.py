"""Iteration 2 UX: demo, mandate inference, PTY, refusal help, usage."""

import io
import json
import os
import pty
import select
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from mandgrid import Mandate, available_backends, infer_mandate
from mandgrid.cli import main
from mandgrid.demo import run_demo
from mandgrid.infer import load_or_infer, mandate_path, save_mandate


def make_project(root: Path) -> Path:
    (root / ".git").mkdir()
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("print('hi')\n")
    (root / ".env").write_text("SECRET=1\n")
    (root / "package.json").write_text('{"name":"x"}\n')
    (root / ".claude").mkdir()
    (root / ".claude" / "settings.json").write_text("{}\n")
    wf = root / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text("ci\n")
    return root


class TestDemo(unittest.TestCase):
    def test_demo_human_output_and_fast(self):
        lines = []
        started = time.monotonic()
        rc = run_demo(out=lines.append)
        elapsed = time.monotonic() - started
        text = "\n".join(lines)
        self.assertEqual(rc, 0)
        self.assertLess(elapsed, 60)
        self.assertIn("cannot execute", text)
        self.assertIn("mandgrid run -- claude", text)
        self.assertNotIn("{", text)  # no raw JSON


class TestInference(unittest.TestCase):
    def test_infers_secrets_hosts_protected(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            spec, notes = infer_mandate(str(root), "claude")
            self.assertIn(".env", spec["secret_paths"])
            self.assertIn("api.anthropic.com", spec["hosts"])
            self.assertIn("registry.npmjs.org", spec["hosts"])
            self.assertIn(".github/workflows", spec["protected_paths"])
            self.assertIn("claude", spec["commands"])
            self.assertTrue(any("git" in n for n in notes))
            # Compiles cleanly.
            Mandate.from_dict(spec).compile()

    def test_saved_mandate_wins_second_run(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            spec, _, is_new = load_or_infer(str(root), "claude")
            self.assertTrue(is_new)
            save_mandate(spec)
            spec2, _, is_new2 = load_or_infer(str(root), "claude")
            self.assertFalse(is_new2)
            self.assertEqual(spec2["workspace"], spec["workspace"])


class TestCliRun(unittest.TestCase):
    def run_cli(self, argv, cwd):
        old = os.getcwd()
        os.chdir(cwd)
        out, err = io.StringIO(), io.StringIO()
        try:
            with redirect_stdout(out), redirect_stderr(err):
                rc = main(argv)
        finally:
            os.chdir(old)
        return rc, out.getvalue(), err.getvalue()

    def test_run_without_mandate_file_yes_then_instant(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            rc, out, err = self.run_cli(
                ["run", "--yes", "--no-tty", "--", "ls", "src"], root)
            self.assertEqual(rc, 0, err)
            self.assertIn("app.py", out)
            self.assertIn("inferred a mandate", err)
            self.assertTrue(mandate_path(str(root)).exists())
            # Second run: no confirmation screen.
            rc, out, err = self.run_cli(
                ["run", "--no-tty", "--", "ls", "src"], root)
            self.assertEqual(rc, 0, err)
            self.assertNotIn("inferred a mandate", err)

    def test_run_noninteractive_without_yes_refuses_to_guess(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            rc, _, err = self.run_cli(
                ["run", "--no-tty", "--", "ls", "src"], root)
            self.assertEqual(rc, 2)
            self.assertIn("--yes", err)

    def test_secret_invisible_and_protected_readonly(self):
        if not available_backends().get("bubblewrap"):
            self.skipTest("bubblewrap unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            rc, out, _ = self.run_cli(
                ["run", "--yes", "--no-tty", "--", "cat", ".env"], root)
            self.assertIn(rc, (0, 1))  # masked: empty or unreadable
            self.assertNotIn("SECRET", out)
            rc, _, _ = self.run_cli(
                ["run", "--no-tty", "--", "sh", "-c",
                 "echo pwn > .github/workflows/ci.yml"], root)
            self.assertEqual(
                (root / ".github/workflows/ci.yml").read_text(), "ci\n")

    def test_refusal_has_next_action(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            self.run_cli(["run", "--yes", "--no-tty", "--", "ls"], root)
            rc, _, err = self.run_cli(
                ["run", "--no-tty", "--", "definitely-not-a-cmd"], root)
            self.assertEqual(rc, 2)
            self.assertIn("refused:", err)
            self.assertIn("Nothing executed", err)
            self.assertIn("mandate.json", err)  # next action

    def test_usage_human_and_json(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            self.run_cli(["run", "--yes", "--no-tty", "--", "ls"], root)
            rc, out, _ = self.run_cli(["usage"], root)
            self.assertEqual(rc, 0)
            self.assertIn("Hosted equivalent", out)
            self.assertIn("$0.35/agent-hour", out)
            rc, out, _ = self.run_cli(["usage", "--json"], root)
            self.assertIn("sessions", json.loads(out))

    def test_login_is_honest(self):
        rc, out, _ = self.run_cli(["login"], ".")
        self.assertEqual(rc, 0)
        self.assertIn("not live yet", out)


class TestInteractivePty(unittest.TestCase):
    def test_pty_echo_inside_sandbox(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_project(Path(td))
            spec, _ = infer_mandate(str(root), "cat")
            mandate = Mandate.from_dict(spec)
            in_master, in_slave = pty.openpty()
            out_master, out_slave = pty.openpty()
            try:
                with mandate.session() as s:
                    import threading
                    result = {}

                    def target():
                        result["rc"] = s.executor.run_interactive(
                            ["cat"], input_fd=in_slave,
                            output_fd=out_slave)

                    t = threading.Thread(target=target, daemon=True)
                    t.start()
                    time.sleep(0.5)
                    os.write(in_master, b"hello-pty\n")
                    buf = b""
                    deadline = time.time() + 5
                    while time.time() < deadline and \
                            b"hello-pty" not in buf:
                        r, _, _ = select.select([out_master], [], [], 0.2)
                        if r:
                            try:
                                buf += os.read(out_master, 4096)
                            except OSError:
                                break
                    self.assertIn(b"hello-pty", buf)
                    os.write(in_master, b"\x04")  # EOF
                    t.join(timeout=5)
                    self.assertFalse(t.is_alive())
                    self.assertTrue(s.verify_receipts())
                    self.assertGreater(s.usage()["exec_seconds"], 0)
            finally:
                for fd in (in_master, in_slave, out_master, out_slave):
                    try:
                        os.close(fd)
                    except OSError:
                        pass


if __name__ == "__main__":
    unittest.main()
