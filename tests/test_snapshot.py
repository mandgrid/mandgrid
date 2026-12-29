"""In-scope destruction: snapshot, destructive detection, undo."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid.sdk import Mandate
from mandgrid.snapshot import WorkspaceSnapshot, undo


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name)
        (self.ws / "src").mkdir()
        (self.ws / "src" / "app.py").write_text("original\n")
        (self.ws / "README.md").write_text("keep\n")
        (self.ws / ".env").write_text("SECRET=xyz\n")
        (self.ws / ".github" / "workflows").mkdir(parents=True)
        (self.ws / ".github" / "workflows" / "ci.yml").write_text("ci\n")

    def tearDown(self):
        self.tmp.cleanup()

    def mandate(self):
        return Mandate(workspace=str(self.ws), read=["."],
                       write=["."], secrets=[".env"],
                       protected=[".github/workflows"],
                       commands={"sh": {}, "rm": {}, "ls": {}})

    def test_agent_deletes_src_warning_receipt_and_undo(self):
        with self.mandate().session(snapshot=True) as s:
            s.shell(["sh", "-c",
                     "rm -rf src; echo hacked > README.md; "
                     "echo new > added.txt"])
        diff = s.workspace_diff
        self.assertEqual(diff["deleted"], ["src/app.py"])
        self.assertTrue(diff["destructive"])
        self.assertIn("src/app.py", diff["important_deleted"])
        receipts = [r for r in s.receipts
                    if r["tool"] == "workspace_diff"]
        self.assertEqual(len(receipts), 1)
        self.assertTrue(
            receipts[0]["meta"]["workspace_diff"]["destructive"])
        self.assertTrue(s.verify_receipts())
        result = undo(self.ws)
        self.assertEqual((self.ws / "src" / "app.py").read_text(),
                         "original\n")
        self.assertEqual((self.ws / "README.md").read_text(), "keep\n")
        self.assertFalse((self.ws / "added.txt").exists())
        self.assertIn("src/app.py", result["restored"])

    def test_secret_and_protected_never_copied(self):
        snap = WorkspaceSnapshot(
            self.ws, [self.ws],
            exclude=[self.ws / ".env",
                     self.ws / ".github" / "workflows"])
        manifest = snap.take()
        self.assertNotIn(".env", manifest["files"])
        self.assertNotIn(".github/workflows/ci.yml",
                         manifest["files"])
        for p in snap.dir.rglob("*"):
            if p.is_file():
                self.assertNotIn(b"SECRET=xyz", p.read_bytes())

    def test_undo_skips_post_run_edits_unless_force(self):
        with self.mandate().session(snapshot=True) as s:
            s.shell(["sh", "-c", "echo agent > README.md"])
        (self.ws / "README.md").write_text("user later edit\n")
        result = undo(self.ws)
        self.assertEqual(result["skipped"], ["README.md"])
        self.assertEqual((self.ws / "README.md").read_text(),
                         "user later edit\n")
        undo(self.ws, force=True)
        self.assertEqual((self.ws / "README.md").read_text(), "keep\n")

    def test_no_change_no_destructive(self):
        with self.mandate().session(snapshot=True) as s:
            s.shell(["ls", "src"])
        self.assertFalse(s.workspace_diff["destructive"])
        self.assertEqual(s.workspace_diff["deleted"], [])

    def test_cli_run_warns_and_undo_restores(self):
        env = dict(os.environ, PYTHONPATH=str(
            Path(__file__).resolve().parents[1] / "src"))
        run = subprocess.run(
            [sys.executable, "-m", "mandgrid.cli", "run", "--yes",
             "--", "sh", "-c", "rm -rf src"],
            cwd=self.ws, capture_output=True, text=True, env=env)
        self.assertIn("WARNING: destructive change", run.stderr)
        self.assertIn("mandgrid undo", run.stderr)
        self.assertFalse((self.ws / "src" / "app.py").exists())
        back = subprocess.run(
            [sys.executable, "-m", "mandgrid.cli", "undo"],
            cwd=self.ws, capture_output=True, text=True, env=env)
        self.assertEqual(back.returncode, 0, back.stderr)
        self.assertEqual((self.ws / "src" / "app.py").read_text(),
                         "original\n")


if __name__ == "__main__":
    unittest.main()
