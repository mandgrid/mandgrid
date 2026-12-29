#!/usr/bin/env python3
"""Measure time-to-first-value in a fresh environment.

    python3 tools/measure_first_run.py --wheel dist/mandgrid-*.whl
    python3 tools/measure_first_run.py --wheel ... --json

Simulates the release-day user path with a local wheel (PyPI not
required): a fresh venv stands in for the user's machine, then

  user step 1: install            (pip install <wheel> / install.sh)
  user step 2: mandgrid demo      (target: install+demo <= 60s)
  user step 3: mandgrid run --yes --no-tty -- ls src
                                  (first wrap; target install+run
                                   <= 180s, zero config files)
  user step 4: mandgrid run --no-tty -- ls src   (second run, no
                                                  confirmation)

`ls src` is the proxy command: it exercises mandate inference,
sandbox startup, and receipts without needing a real agent binary
or network. A real `claude` adds its own startup/auth time, which
is the agent's, not Mandgrid's. Venv creation is harness setup
(the install script creates its own venv inside its one command),
reported separately and not counted as a user step.

With --install-script, step 1 runs install.sh against the local
wheel into a temp HOME instead of pip, measuring the exact
curl|sh path (minus the curl).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO_TARGET_S = 60.0
WRAP_TARGET_S = 180.0


def timed(argv, *, cwd=None, env=None) -> tuple[float, int, str]:
    started = time.monotonic()
    proc = subprocess.run(argv, cwd=cwd, env=env, capture_output=True,
                          text=True, timeout=300)
    return time.monotonic() - started, proc.returncode, \
        proc.stdout + proc.stderr


def make_project(root: Path) -> Path:
    (root / ".git").mkdir(parents=True)
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("print('hi')\n")
    (root / ".env").write_text("SECRET=measure-fixture\n")
    (root / "package.json").write_text('{"name": "measure"}\n')
    return root


def measure(wheel: Path, *, install_script: bool) -> dict:
    results: dict = {"wheel": str(wheel),
                     "install_script": install_script, "steps": []}
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        project = make_project(base / "project")
        env = dict(os.environ)

        if install_script:
            home = base / "home"
            home.mkdir()
            env.update({
                "HOME": str(home),
                "MANDGRID_WHEEL": str(wheel),
                "MANDGRID_INSTALL_METHOD": "venv",
                "MANDGRID_HOME": str(home / ".local/share/mandgrid"),
                "MANDGRID_BIN_DIR": str(home / ".local/bin"),
            })
            seconds, rc, out = timed(
                ["sh", str(ROOT / "install.sh")], env=env)
            mandgrid = str(home / ".local/bin/mandgrid")
            results["harness_venv_seconds"] = None
        else:
            venv = base / "venv"
            harness, rc, out = timed(
                [sys.executable, "-m", "venv", str(venv)])
            if rc != 0:
                raise RuntimeError(f"venv creation failed:\n{out}")
            results["harness_venv_seconds"] = round(harness, 3)
            pip = str(venv / "bin/pip")
            seconds, rc, out = timed(
                [pip, "install", "--quiet", str(wheel)])
            mandgrid = str(venv / "bin/mandgrid")
        if rc != 0:
            raise RuntimeError(f"install failed (rc={rc}):\n{out}")
        results["steps"].append(
            {"step": 1, "what": "install (1 command)",
             "seconds": round(seconds, 3)})
        install_s = seconds

        seconds, rc, out = timed([mandgrid, "demo"], cwd=project,
                                 env=env)
        if rc != 0 or "cannot execute" not in out:
            raise RuntimeError(f"demo failed (rc={rc}):\n{out}")
        results["steps"].append(
            {"step": 2, "what": "mandgrid demo",
             "seconds": round(seconds, 3)})
        results["install_plus_demo_seconds"] = round(
            install_s + seconds, 3)
        results["demo_target_seconds"] = DEMO_TARGET_S
        results["demo_within_target"] = \
            results["install_plus_demo_seconds"] <= DEMO_TARGET_S

        seconds, rc, out = timed(
            [mandgrid, "run", "--yes", "--no-tty", "--", "ls", "src"],
            cwd=project, env=env)
        if rc != 0 or "app.py" not in out:
            raise RuntimeError(f"first run failed (rc={rc}):\n{out}")
        results["steps"].append(
            {"step": 3,
             "what": "mandgrid run --yes -- ls src (first wrap, "
                     "mandate inferred)",
             "seconds": round(seconds, 3)})
        results["install_plus_first_run_seconds"] = round(
            install_s + seconds, 3)
        results["wrap_target_seconds"] = WRAP_TARGET_S
        results["wrap_within_target"] = \
            results["install_plus_first_run_seconds"] <= \
            WRAP_TARGET_S

        seconds, rc, out = timed(
            [mandgrid, "run", "--no-tty", "--", "ls", "src"],
            cwd=project, env=env)
        if rc != 0 or "inferred a mandate" in out:
            raise RuntimeError(
                f"second run failed or re-asked (rc={rc}):\n{out}")
        results["steps"].append(
            {"step": 4,
             "what": "mandgrid run -- ls src (second run, "
                     "no confirmation)",
             "seconds": round(seconds, 3)})
        results["user_commands_to_demo"] = 2
        results["user_commands_to_wrap"] = 2
        results["config_files_written_by_user"] = 0
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure install -> demo -> run in a fresh venv.")
    parser.add_argument("--wheel", required=True,
                        help="local wheel to install (pre-release "
                             "proof; no PyPI needed)")
    parser.add_argument("--install-script", action="store_true",
                        help="install via install.sh into a temp "
                             "HOME instead of pip into a venv")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    wheel = Path(args.wheel).resolve()
    if not wheel.exists():
        print(f"error: wheel not found: {wheel}\n"
              "       Build one first: python3 -m pip wheel . "
              "-w dist --no-deps", file=sys.stderr)
        return 2
    results = measure(wheel, install_script=args.install_script)
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        if results["harness_venv_seconds"] is not None:
            print(f"  (harness venv creation: "
                  f"{results['harness_venv_seconds']:.2f}s, "
                  "not a user step)")
        for s in results["steps"]:
            print(f"  step {s['step']}: {s['what']:<52} "
                  f"{s['seconds']:.2f}s")
        print(f"  install+demo: "
              f"{results['install_plus_demo_seconds']:.2f}s "
              f"(target <= {DEMO_TARGET_S:.0f}s, "
              f"{'OK' if results['demo_within_target'] else 'MISS'})")
        print(f"  install+first run: "
              f"{results['install_plus_first_run_seconds']:.2f}s "
              f"(target <= {WRAP_TARGET_S:.0f}s, "
              f"{'OK' if results['wrap_within_target'] else 'MISS'})")
        print("  user commands: 2 to demo, 2 to wrap; "
              "config files written by user: 0")
    return 0 if results["demo_within_target"] and \
        results["wrap_within_target"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
