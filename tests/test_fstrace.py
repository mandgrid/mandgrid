"""Iteration 7: host-side FS trace for wrapped interactive agents.

The inner file I/O of `mandgrid run -- claude` used to be invisible
to receipts, so tighten could not shrink path grants for interactive
sessions. inotify on the workspace (host side) now records it.

Measured facts these tests pin down:
- successful inner reads/writes are traced (bubblewrap bind mounts
  are the same inodes, so host inotify sees sandbox I/O);
- failed secret/protected attempts leave NO host event (inotify
  reports success, not intent) -- secret_access stays empty while
  the boundary holds;
- successful secret reads / protected writes (plain backend) ARE
  flagged in the fs_trace receipt;
- tighten compiles the FS trace into shrunken path grants, and an
  incomplete trace keeps path grants unshrunk.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mandgrid import Mandate
from mandgrid.fstrace import FsTrace
from mandgrid.infer import infer_mandate
from mandgrid.isolation import available_backends
from mandgrid.tighten import format_report, tighten

AGENT = ("cat src/app.py src/f0.txt tests/f1.txt > /dev/null; "
         "echo report > out/report.txt; "
         "mkdir -p build/sub; echo x > build/sub/f.txt; "
         "cat .env; echo pwn > .github/workflows/ci.yml; "
         "ls docs > /dev/null; true")


def make_repo(root: Path) -> Path:
    (root / ".git").mkdir()
    for d in ("src", "tests", "docs", "infra", "out", "assets",
              "scripts", "vendor"):
        (root / d).mkdir()
        for i in range(10):
            (root / d / f"f{i}.txt").write_text("x\n")
    (root / "src" / "app.py").write_text("print(1)\n")
    (root / ".env").write_text("SECRET=<redacted>\n")
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "ci.yml").write_text("ci\n")
    (root / "package.json").write_text("{}\n")
    return root


def run_agent_interactive(mandate, agent=AGENT):
    devnull = os.open("/dev/null", os.O_RDONLY)
    out_path = Path(tempfile.mktemp(prefix="mandgrid-agent-"))
    outfd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
    try:
        with mandate.session() as s:
            rc = s.executor.run_interactive(
                ["sh", "-c", agent], input_fd=devnull, output_fd=outfd)
            isolation = s.isolation
        return rc, isolation, list(s.receipts)
    finally:
        os.close(devnull)
        os.close(outfd)
        out_path.unlink(missing_ok=True)


def fs_metas(receipts):
    return [r["meta"]["fs_trace"] for r in receipts
            if r["tool"] == "fs_trace"]


@unittest.skipUnless(available_backends().get("bubblewrap"),
                     "bubblewrap required")
class TestInteractiveFsTrace(unittest.TestCase):
    def test_inner_io_traced_and_tighten_shrinks_paths(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_repo(Path(td))
            spec, _ = infer_mandate(str(root), "sh")
            self.assertEqual(spec["read_paths"], ["."])
            self.assertEqual(spec["write_paths"], ["."])
            rc, isolation, receipts = run_agent_interactive(
                Mandate.from_dict(spec))
            self.assertEqual(rc, 0)
            metas = fs_metas(receipts)
            self.assertTrue(metas, "no fs_trace receipt")
            reads = set().union(*(m["reads"] for m in metas))
            writes = set().union(*(m["writes"] for m in metas))
            self.assertIn("src/app.py", reads)
            self.assertIn("tests/f1.txt", reads)
            self.assertIn("out/report.txt", writes)
            # New-directory race: file written inside a dir created
            # during the window is still recorded.
            self.assertIn("build/sub/f.txt", writes)
            # Blocked attempts are invisible to inotify (success,
            # not intent) -- and the boundary held.
            for m in metas:
                self.assertEqual(m["secret_access"], [])
                self.assertEqual(m["protected_write"], [])
                self.assertTrue(m["complete"])
            self.assertIn("SECRET=", (root / ".env").read_text())
            self.assertEqual(
                (root / ".github/workflows/ci.yml").read_text(), "ci\n")

            new, report = tighten(spec, receipts, keep_commands=["sh"])
            print("\n[fstrace tighten]", json.dumps(report))
            self.assertEqual(new["read_paths"],
                             [".env", "docs", "src", "tests"])
            self.assertEqual(new["write_paths"], ["build", "out"])
            # Secret stays secret even though grants no longer reach
            # it (future grant growth must not expose it).
            self.assertEqual(new["secret_paths"], [".env"])
            self.assertGreater(
                report["readable_files"]["reduction_pct"], 50)
            self.assertGreater(
                report["writable_files"]["reduction_pct"], 80)
            self.assertEqual(report["fs_trace"]["secret_access"], [])
            # Same agent work still runs under the tightened mandate.
            rc2, _, _ = run_agent_interactive(Mandate.from_dict(new))
            self.assertEqual(rc2, 0)

    def test_shell_windows_traced_host_noise_not_attributed(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_repo(Path(td))
            mandate = Mandate(
                workspace=td, read=["."], write=["."],
                secrets=[".env"], protected=[".github/workflows"],
                commands=["cat", "sh"])
            with mandate.session() as s:
                # Host-side tool read is receipted as read_file, and
                # must not double-count as agent FS access.
                s.read_file("docs/f0.txt")
                s.shell(["cat", "src/app.py"])
                s.shell(["cat", ".env"])  # masked: fails, no event
            metas = fs_metas(s.receipts)
            reads = set().union(*(m["reads"] for m in metas)) \
                if metas else set()
            self.assertIn("src/app.py", reads)
            self.assertNotIn("docs/f0.txt", reads)
            self.assertNotIn(".env", reads)
            for m in metas:
                self.assertEqual(m["secret_access"], [])


class TestPlainBackendFlags(unittest.TestCase):
    def test_successful_secret_and_protected_access_flagged(self):
        # Plain is not isolation: the agent really can read the
        # secret and write the protected file. The trace must say so.
        with tempfile.TemporaryDirectory() as td:
            root = make_repo(Path(td))
            mandate = Mandate(
                workspace=td, read=["."], write=["."],
                secrets=[".env"], protected=[".github/workflows"],
                commands=["sh"])
            with mandate.session(isolation="plain") as s:
                s.shell(["sh", "-c",
                         "cat .env > /dev/null; "
                         "echo pwn > .github/workflows/ci.yml"])
            metas = fs_metas(s.receipts)
            self.assertTrue(metas)
            self.assertIn(".env", metas[-1]["secret_access"])
            self.assertIn(".github/workflows/ci.yml",
                          metas[-1]["protected_write"])
            receipt = [r for r in s.receipts
                       if r["tool"] == "fs_trace"][-1]
            self.assertIn("secret_read:", receipt["reason"])
            self.assertIn("protected_write:", receipt["reason"])
            self.assertTrue(s.verify_receipts())


class TestDegradationAndIncomplete(unittest.TestCase):
    def test_inotify_unavailable_degrades_honestly(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_repo(Path(td))
            mandate = Mandate(workspace=td, read=["src"], write=["out"],
                              commands=["cat"])
            with mock.patch("mandgrid.fstrace._load_libc",
                            return_value=(None, "no inotify here")):
                with mandate.session() as s:
                    self.assertFalse(s.fs_trace.available)
                    out = s.shell(["cat", "src/app.py"])
                    self.assertIn("print", out.value)
            metas = fs_metas(s.receipts)
            self.assertTrue(metas, "unavailability must be receipted")
            self.assertFalse(metas[-1]["available"])
            self.assertIn("no inotify here",
                          [r for r in s.receipts
                           if r["tool"] == "fs_trace"][-1]["reason"])

    def test_watch_truncation_marks_incomplete(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_repo(Path(td))
            trace = FsTrace(root, max_watches=2).start()
            try:
                self.assertTrue(trace.available)
                summary = trace.summary()
                self.assertFalse(summary["complete"])
                self.assertTrue(summary["truncated"])
            finally:
                trace.stop()

    def test_incomplete_trace_keeps_path_grants(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_repo(Path(td))
            spec, _ = infer_mandate(str(root), "sh")
            receipts = [{
                "tool": "fs_trace", "detail": "reads=1 writes=0",
                "decision": "executed", "reason": "incomplete",
                "meta": {"fs_trace": {
                    "available": True, "complete": False,
                    "overflow": 3, "truncated": False,
                    "reads": ["src/app.py"], "writes": [],
                    "dir_reads": [], "dir_writes": [],
                    "secret_access": [], "secret_write": [],
                    "protected_read": [], "protected_write": []}},
            }, {
                "tool": "shell", "detail": "sh -c true",
                "decision": "executed", "reason": "within mandate",
            }]
            new, report = tighten(spec, receipts, keep_commands=["sh"])
            self.assertEqual(new["read_paths"], ["."])
            self.assertEqual(new["write_paths"], ["."])
            self.assertTrue(
                report["fs_trace"]["paths_kept_incomplete_trace"])
            self.assertIn("INCOMPLETE", format_report(report))
            # Commands still shrink from exact executor receipts.
            self.assertEqual(set(new["commands"]), {"sh"})

    def test_fs_trace_can_be_disabled(self):
        with tempfile.TemporaryDirectory() as td:
            root = make_repo(Path(td))
            mandate = Mandate(workspace=td, read=["src"], write=["out"],
                              commands=["cat"])
            with mandate.session(fs_trace=False) as s:
                self.assertIsNone(s.fs_trace)
                s.shell(["cat", "src/app.py"])
            self.assertEqual(fs_metas(s.receipts), [])


if __name__ == "__main__":
    unittest.main()
