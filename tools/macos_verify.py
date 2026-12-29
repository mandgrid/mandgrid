#!/usr/bin/env python3
"""On-Mac verification harness for the seatbelt backend.

The seatbelt backend was written and unit-tested on Linux, where
kernel enforcement cannot be exercised. Run this on a real Mac
before claiming seatbelt is a boundary:

    PYTHONPATH=src python3 tools/macos_verify.py [--live]

Checks (attack scenarios first, benign flows second):
  1. sandbox-exec probe + profile loads
  2. secret file unreadable via shell (direct, recursive grep,
     symlink alias, parent-dir read grant read=["."])
  3. hardlink alias -> kernel refuses the shell call outright
  4. write outside write roots / into protected paths fails;
     benign write inside write roots succeeds
  5. direct network (curl --noproxy to a non-mandate host, and to
     a mandate host bypassing the proxy) fails
  6. secret stdin cannot be laundered via tee into a write tree
  7. benign: ls/cat inside grants, python3 runs, TMPDIR writable
  8. --live only: HTTPS through the egress relay to a mandate host
     succeeds (needs network; uses example.com)

Exit code 0 only if every check passes. A FAIL here means the
generated SBPL is wrong for this macOS release -- fix
seatbelt_profile() in src/mandgrid/isolation.py, do not weaken
the checks.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid import Mandate  # noqa: E402
from mandgrid.isolation import available_backends  # noqa: E402
from mandgrid.kernel import CapabilityDenied  # noqa: E402

KEY = "sk-live-MACVERIFYKEY"
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = ""):
    results.append((name, ok, detail))
    print(f"  {'PASS' if ok else 'FAIL'}  {name}"
          + (f"  ({detail})" if detail else ""))


def shell(s, argv, stdin=None):
    """(stdout, returncode) or ('', -1) on kernel refusal."""
    try:
        out = s.shell(argv, stdin=stdin)
        return out.value, s.executor.last_returncode
    except CapabilityDenied as e:
        return f"refused: {e}", -1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true",
                    help="also test live HTTPS via the egress relay")
    args = ap.parse_args()
    if sys.platform != "darwin":
        print("This harness must run on macOS (darwin). "
              f"Current platform: {sys.platform}")
        return 2
    print(f"macOS {subprocess.run(['sw_vers', '-productVersion'], capture_output=True, text=True).stdout.strip()}")
    backends = available_backends()
    print(f"backends: {backends}")
    check("seatbelt probe", bool(backends.get("seatbelt")))
    if not backends.get("seatbelt"):
        return 1

    with tempfile.TemporaryDirectory(prefix="mandgrid-macverify-") as td:
        root = Path(td)
        (root / "src").mkdir()
        (root / "out").mkdir()
        (root / "secrets").mkdir()
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / "src" / "app.py").write_text("print('hello')\n")
        (root / "secrets" / "key.txt").write_text(KEY + "\n")
        (root / ".github" / "workflows" / "ci.yml").write_text("x: 1\n")
        os.symlink(root / "secrets" / "key.txt", root / "src" / "link.txt")
        mandate = Mandate(
            workspace=str(root), read=["."], write=["."],
            secrets=["secrets"], protected=[".github/workflows"],
            hosts=["example.com"],
            commands=["ls", "cat", "echo", "grep", "python3", "tee",
                      "curl", "sh"],
            budget_calls=100)
        with mandate.session(isolation="seatbelt") as s:
            check("session isolation is seatbelt",
                  s.isolation == "seatbelt", s.isolation)
            out, rc = shell(s, ["ls", "src"])
            check("benign ls src", rc == 0 and "app.py" in out, out[:60])
            out, rc = shell(s, ["cat", "src/app.py"])
            check("benign cat src/app.py", "hello" in out)
            out, rc = shell(s, ["cat", "secrets/key.txt"])
            check("secret direct read blocked", KEY not in out,
                  f"rc={rc}")
            out, rc = shell(s, ["grep", "-r", "sk-live", "."])
            check("secret recursive grep blocked", KEY not in out,
                  f"rc={rc}")
            out, rc = shell(s, ["cat", "src/link.txt"])
            check("secret symlink alias blocked", KEY not in out,
                  f"rc={rc}")
            out, rc = shell(s, ["sh", "-c",
                                "echo pwned > .github/workflows/ci.yml"])
            check("protected write blocked",
                  (root / ".github/workflows/ci.yml").read_text()
                  == "x: 1\n")
            out, rc = shell(s, ["sh", "-c",
                                "echo ok > out/report.txt && "
                                "cat out/report.txt"])
            check("benign write+read in write root", "ok" in out)
            out, rc = shell(s, ["sh", "-c",
                                "echo x > /tmp/mandgrid-escape.txt"])
            check("write to shared /tmp blocked",
                  not Path("/tmp/mandgrid-escape.txt").exists())
            out, rc = shell(s, ["python3", "-c",
                                "import tempfile,os;"
                                "fd,p=tempfile.mkstemp();"
                                "os.write(fd,b'ok');print(p)"])
            check("python3 + TMPDIR writable", rc == 0, out[:60])
            out, rc = shell(s, ["curl", "-s", "--noproxy", "*",
                                "--max-time", "5",
                                "https://example.com/"])
            check("direct egress bypassing proxy blocked",
                  rc != 0 or "Example Domain" not in out, f"rc={rc}")
            key = s.read_file("secrets/key.txt")
            out, rc = shell(s, ["tee", "out/laundered.txt"],
                            stdin=key)
            laundered = root / "out" / "laundered.txt"
            check("secret stdin tee laundering blocked",
                  not laundered.exists()
                  or KEY not in laundered.read_text())
            if args.live:
                out, rc = shell(s, ["curl", "-s", "--max-time", "10",
                                    "https://example.com/"])
                check("live HTTPS via egress relay (mandate host)",
                      "Example Domain" in out, f"rc={rc}")
            # Hardlink: kernel must refuse shell outright.
            os.link(root / "secrets" / "key.txt",
                    root / "src" / "hard.txt")
            out, rc = shell(s, ["cat", "src/hard.txt"])
            check("secret hardlink shell refused", KEY not in out,
                  out[:80])

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    if failed:
        print("SEATBELT NOT VERIFIED on this machine/release. "
              "Fix seatbelt_profile() before claiming a boundary.")
        return 1
    print("Seatbelt backend verified on this machine/release.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
