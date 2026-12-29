"""Iteration 5: trace -> least-privilege mandate + approval model."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from mandgrid import Mandate
from mandgrid.cli import main
from mandgrid.infer import infer_mandate, mandate_path, save_mandate
from mandgrid.kernel import CapabilityDenied
from mandgrid.tighten import approval_model, tighten


def make_repo(root: Path) -> Path:
    (root / ".git").mkdir()
    for d in ("src", "tests", "docs", "infra", "out"):
        (root / d).mkdir()
        for i in range(5):
            (root / d / f"f{i}.txt").write_text("x\n")
    (root / "src" / "app.py").write_text("print(1)\n")
    (root / ".env").write_text("SECRET=1\n")
    (root / "package.json").write_text("{}\n")
    (root / "pyproject.toml").write_text("[project]\n")
    return root


def do_work(mandate):
    with mandate.session() as s:
        s.read_file("src/app.py")
        s.shell(["ls", "src"])
        s.write_file("out/report.txt", "done")
        s.http_fetch("https://api.anthropic.com/v1/models")
        return list(s.receipts)


class TestTighten(unittest.TestCase):
    def test_trace_tightens_and_same_work_passes(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_repo(Path(td))
            spec, _ = infer_mandate(str(root), "claude")
            receipts = do_work(Mandate.from_dict(spec))
            new, report = tighten(spec, receipts)
            print("\n[tighten]", json.dumps(report))
            # Only exercised capability survives.
            self.assertEqual(set(new["commands"]), {"ls"})
            self.assertEqual(new["hosts"], ["api.anthropic.com"])
            self.assertIn("src", new["read_paths"])
            self.assertIn("out", new["write_paths"])
            self.assertNotIn(".", new["write_paths"])
            self.assertGreater(report["commands"]["reduction_pct"], 90)
            self.assertGreater(
                report["writable_files"]["reduction_pct"], 50)
            # Same work passes under the tightened mandate...
            do_work(Mandate.from_dict(new))
            # ...and unused capability is now impossible.
            with Mandate.from_dict(new).session() as s:
                with self.assertRaises(CapabilityDenied):
                    s.shell(["curl", "https://registry.npmjs.org/"])
                with self.assertRaises(CapabilityDenied):
                    s.write_file("infra/f0.txt", "pwn")
                with self.assertRaises(CapabilityDenied):
                    s.http_fetch("https://registry.npmjs.org/")

    def test_keep_agent_command(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_repo(Path(td))
            spec, _ = infer_mandate(str(root), "claude")
            receipts = do_work(Mandate.from_dict(spec))
            new, _ = tighten(spec, receipts, keep_commands=["claude"])
            self.assertIn("claude", new["commands"])

    def test_cli_tighten_apply_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_repo(Path(td))
            old = os.getcwd()
            os.chdir(root)
            try:
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = main(["run", "--yes", "--no-tty", "--",
                               "ls", "src"])
                self.assertEqual(rc, 0, err.getvalue())
                self.assertTrue(
                    (root / ".mandgrid" / "receipts.jsonl").exists())
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = main(["tighten", "--apply"])
                self.assertEqual(rc, 0)
                self.assertIn("commands", out.getvalue())
                spec = json.loads(mandate_path(str(root)).read_text())
                self.assertEqual(set(spec["commands"]), {"ls"})
                # Tightened mandate still runs the same command.
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = main(["run", "--no-tty", "--", "ls", "src"])
                self.assertEqual(rc, 0, err.getvalue())
            finally:
                os.chdir(old)


class TestApprovalModel(unittest.TestCase):
    def test_model_numbers(self):
        rows = approval_model()
        print("\n[approval model]", json.dumps(rows))
        for r in rows:
            self.assertGreater(r["vanilla_prompts"], 10)
            self.assertGreater(r["reduction_first_pct"], 85)
            self.assertGreaterEqual(r["reduction_repeat_pct"],
                                    r["reduction_first_pct"])


if __name__ == "__main__":
    unittest.main()
