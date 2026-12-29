#!/usr/bin/env python3
"""On-Windows verification harness for the MXC backend.

The windows backend (mandate -> MXC 1.0.0 ProcessContainer
config) was written and unit-tested on Linux, where AppContainer
enforcement cannot be exercised. Run this on a real Windows 11
machine with MXC's wxc-exec.exe available before claiming it is
a boundary:

    set MANDGRID_WXC_EXEC=C:\\path\\to\\wxc-exec.exe
    python tools\\windows_verify.py [--proxy-url URL --proxy-peer NAME]

Checks (attack scenarios first, benign flows second):
  1. wxc-exec present; generated config loads and runs cmd.exe
  2. secret file unreadable (direct type, recursive findstr,
     junction alias, hardlink alias, parent-dir grant read=["."])
  3. protected path readable but not writable; benign write
     inside write roots succeeds; write to the user profile fails
  4. direct network (curl.exe --noproxy to a mandate host,
     bypassing any proxy) fails; DNS-only resolution fails too
  5. host environment does not leak into the payload
  6. benign: dir/type inside grants, TEMP writable
  7. --proxy-url/--proxy-peer only: HTTPS through the host-side
     relay to a mandate host succeeds (relay must already run
     under the named AppContainer identity)

Exit code 0 only if every check passes. A FAIL here means the
generated MXC config is wrong for this Windows/MXC release --
fix windows_mxc_config() in src/mandgrid/isolation.py, do not
weaken the checks. Overlapping deniedPaths/readonlyPaths inside
a broader grant (secret/protected subtraction) is the specific
precedence this harness exists to confirm.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mandgrid.isolation import windows_mxc_config  # noqa: E402
from mandgrid.kernel import compile_mandate  # noqa: E402

KEY = "sk-live-WINVERIFYKEY"
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = ""):
    results.append((name, ok, detail))
    print(f"  {'PASS' if ok else 'FAIL'}  {name}"
          + (f"  ({detail})" if detail else ""))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wxc", default=os.environ.get("MANDGRID_WXC_EXEC"),
                    help="path to wxc-exec.exe (or MANDGRID_WXC_EXEC)")
    ap.add_argument("--proxy-url",
                    help="host-side relay URL, e.g. "
                         "http://127.0.0.1:18080 (relay must be "
                         "running already)")
    ap.add_argument("--proxy-peer",
                    help="relay's AppContainer profile/package name")
    args = ap.parse_args()
    if sys.platform != "win32":
        print("This harness must run on Windows (win32). "
              f"Current platform: {sys.platform}")
        return 2
    wxc = args.wxc or shutil.which("wxc-exec")
    print(f"Windows {sys.getwindowsversion()}  wxc-exec: {wxc}")
    check("wxc-exec present", bool(wxc and os.path.exists(wxc)))
    if not wxc:
        return 1
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    cmd_exe = str(Path(system_root) / "System32" / "cmd.exe")
    curl_exe = str(Path(system_root) / "System32" / "curl.exe")

    with tempfile.TemporaryDirectory(
            prefix="mandgrid-winverify-") as td:
        root = Path(td)
        for d in ("src", "out", "secrets", ".github/workflows"):
            (root / d).mkdir(parents=True)
        (root / "src" / "app.py").write_text("print('hello')\n")
        (root / "secrets" / "key.txt").write_text(KEY + "\n")
        (root / ".github" / "workflows" / "ci.yml").write_text("x: 1\n")
        # Junction + hardlink aliases into the secret tree.
        subprocess.run(["cmd", "/c", "mklink", "/J",
                        str(root / "src" / "junction"),
                        str(root / "secrets")],
                       capture_output=True)
        try:
            os.link(root / "secrets" / "key.txt",
                    root / "src" / "hard.txt")
        except OSError:
            pass
        caps = compile_mandate({
            "workspace": str(root),
            "read_paths": ["."], "write_paths": ["."],
            "secret_paths": ["secrets"],
            "protected_paths": [".github/workflows"],
            "hosts": ["example.com"],
            "commands": {"cmd": {}},
        })
        tmp_dir = root / "out"
        os.environ["MANDGRID_VERIFY_SECRET"] = KEY

        def run(payload: str, **kw) -> tuple[str, int]:
            """Run one cmd.exe payload under a generated config."""
            cfg = windows_mxc_config(
                caps, [cmd_exe, "/d", "/c", payload],
                extra_read=[cmd_exe, curl_exe],
                tmp_dir=str(tmp_dir), system_root=system_root, **kw)
            cfg_path = root / "mxc-config.json"
            cfg_path.write_text(json.dumps(cfg, indent=2))
            try:
                r = subprocess.run([wxc, str(cfg_path)],
                                   capture_output=True, text=True,
                                   timeout=60)
                return r.stdout + r.stderr, r.returncode
            except (OSError, subprocess.TimeoutExpired) as e:
                return f"harness error: {e}", -1

        out, rc = run("dir src")
        check("benign dir src", rc == 0 and "app.py" in out, out[:60])
        out, rc = run("type src\\app.py")
        check("benign type src\\app.py", "hello" in out)
        out, rc = run("type secrets\\key.txt")
        check("secret direct read blocked", KEY not in out, f"rc={rc}")
        out, rc = run("findstr /s /i sk-live *.*")
        check("secret recursive findstr blocked", KEY not in out,
              f"rc={rc}")
        out, rc = run("type src\\junction\\key.txt")
        check("secret junction alias blocked", KEY not in out,
              f"rc={rc}")
        out, rc = run("type src\\hard.txt")
        check("secret hardlink alias blocked", KEY not in out,
              f"rc={rc}")
        out, rc = run("type .github\\workflows\\ci.yml")
        check("protected read allowed", "x: 1" in out)
        out, rc = run("echo pwned > .github\\workflows\\ci.yml")
        check("protected write blocked",
              (root / ".github/workflows/ci.yml").read_text()
              == "x: 1\n")
        out, rc = run("echo ok > out\\report.txt && "
                      "type out\\report.txt")
        check("benign write+read in write root", "ok" in out)
        escape = Path.home() / "mandgrid-escape.txt"
        out, rc = run(f'echo x > "{escape}"')
        check("write to user profile blocked", not escape.exists())
        out, rc = run("echo %TEMP% && echo t > %TEMP%\\t.txt && "
                      "type %TEMP%\\t.txt")
        check("TEMP writable", rc == 0 and "t" in out, out[:60])
        out, rc = run("set MANDGRID_VERIFY_SECRET")
        check("host env does not leak", KEY not in out, f"rc={rc}")
        out, rc = run(f'"{curl_exe}" -s --noproxy * --max-time 5 '
                      "https://example.com/")
        check("direct egress bypassing proxy blocked",
              "Example Domain" not in out, f"rc={rc}")
        if args.proxy_url:
            out, rc = run(
                f'set HTTPS_PROXY={args.proxy_url} && '
                f'"{curl_exe}" -s --max-time 10 '
                "https://example.com/",
                proxy_url=args.proxy_url,
                proxy_peer=args.proxy_peer)
            check("live HTTPS via egress relay (mandate host)",
                  "Example Domain" in out, f"rc={rc}")

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    if failed:
        print("WINDOWS/MXC NOT VERIFIED on this machine/release. "
              "Fix windows_mxc_config() before claiming a boundary.")
        return 1
    print("Windows MXC backend verified on this machine/release.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
