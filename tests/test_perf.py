"""Performance regression tests (iteration 4).

Bounds are deliberately loose (shared CI CPUs vary by an order of
magnitude); they exist to catch the specific regressions fixed in
iteration 4, each of which was 5-100x over the bound on the dev VM:

- Session create+close paid ~28ms building a urllib opener / loading
  the CA bundle, plus 200ms in relay stop() waiting out an accept()
  timeout: 228ms total. Bound: 100ms (best of 5).
- Shell with egress relay paid ~110ms importing the mandgrid package
  in the in-sandbox forwarder: 170ms per call. Bound: 120ms median.
- Hardlink scan walked bound trees on every shell call (~80ms for
  2,000 files) even when no secret file had a second link, making a
  hardlink impossible. Bound: scan of a 2,000-file tree < 20ms, and
  a real hardlink is still found.
- `import mandgrid` pulled in ssl/urllib.request via eager exports.
  Deterministic check instead of a timing bound.
"""

import os
import statistics
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from mandgrid import Mandate
from mandgrid.isolation import available_backends, find_secret_hardlinks
from mandgrid.kernel import compile_mandate

SRC = Path(__file__).resolve().parent.parent / "src"


def _workspace(tmp, big=False):
    ws = Path(tmp)
    (ws / "src").mkdir()
    (ws / "out").mkdir()
    (ws / "secrets").mkdir()
    (ws / "src" / "app.py").write_text("x = 1\n")
    (ws / "secrets" / "key.txt").write_text("SECRET-VALUE-123456\n")
    if big:
        for i in range(40):
            d = ws / "src" / f"pkg{i}"
            d.mkdir()
            for j in range(50):
                (d / f"mod{j}.py").write_text("x = 1\n")
    return ws


class PerfTest(unittest.TestCase):
    def test_session_create_close_with_relay_fast(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _workspace(tmp)
            mandate = Mandate(workspace=str(ws), read=["src", "secrets"],
                              write=["out"], secrets=["secrets"],
                              hosts=["api.example.com"],
                              commands=["true"])
            times = []
            for _ in range(5):
                start = time.perf_counter()
                with mandate.session():
                    pass
                times.append(time.perf_counter() - start)
            self.assertLess(min(times), 0.100,
                            f"session create+close {min(times)*1000:.0f}ms")

    @unittest.skipUnless(available_backends().get("bubblewrap"),
                         "bubblewrap required")
    def test_shell_with_relay_overhead_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _workspace(tmp)
            mandate = Mandate(workspace=str(ws), read=["src", "secrets"],
                              write=["out"], secrets=["secrets"],
                              hosts=["api.example.com"],
                              commands=["true"])
            with mandate.session() as session:
                session.shell(["true"])  # warm
                times = []
                for _ in range(7):
                    start = time.perf_counter()
                    session.shell(["true"])
                    times.append(time.perf_counter() - start)
            self.assertLess(statistics.median(times), 0.120,
                            f"relay shell median "
                            f"{statistics.median(times)*1000:.0f}ms")

    def test_hardlink_scan_fast_path_and_still_finds(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = _workspace(tmp, big=True)
            caps = compile_mandate({
                "workspace": str(ws), "read_paths": ["."],
                "write_paths": ["."], "secret_paths": ["secrets"],
                "hosts": [], "commands": {"true": {}},
            })
            start = time.perf_counter()
            found = find_secret_hardlinks(caps, caps.read_paths)
            elapsed = time.perf_counter() - start
            self.assertEqual(found, [])
            self.assertLess(elapsed, 0.020,
                            f"hardlink scan {elapsed*1000:.0f}ms")
            # A real hardlink bumps st_nlink and must still be found.
            link = ws / "src" / "leak.txt"
            os.link(ws / "secrets" / "key.txt", link)
            found = find_secret_hardlinks(caps, caps.read_paths)
            self.assertEqual([str(p) for p in found], [str(link)])

    def test_import_mandgrid_is_lazy(self):
        code = ("import sys, mandgrid; "
                "assert 'ssl' not in sys.modules, 'ssl imported'; "
                "assert 'urllib.request' not in sys.modules; "
                "from mandgrid import Mandate; "
                "assert mandgrid.Mandate is Mandate; "
                "print('ok')")
        env = {**os.environ, "PYTHONPATH": str(SRC)}
        out = subprocess.run([sys.executable, "-c", code], env=env,
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("ok", out.stdout)


if __name__ == "__main__":
    unittest.main()
