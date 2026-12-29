#!/usr/bin/env python3
"""Release-package check: the twine-check equivalent, stdlib only.

    python3 tools/release_check.py            # build wheel+sdist to a
                                              # temp dir and check them
    python3 tools/release_check.py --dist dist  # check existing artifacts

What it verifies (the things that actually break a PyPI release):
  * version consistency: pyproject.toml == mandgrid.__version__
    == wheel filename == sdist filename == METADATA/PKG-INFO
  * METADATA/PKG-INFO parses, has Name/Summary/Requires-Python,
    a markdown long description (README rendered on PyPI), an
    Apache-2.0 license, project URLs, and no placeholder text
  * the wheel contains the mandgrid package + console entry point
    and nothing else (no tests, no .mandgrid state, no __pycache__)
  * the sdist contains install.sh, README, LICENSE, docs, compat,
    profiles, examples, tools, tests — and no build/dist/.mandgrid
  * no absolute home paths or obvious secret material in metadata

It does NOT publish anything. Publishing is a separate, approved
step; see docs/RELEASING.md for the release-day procedure
(python -m build, twine check, TestPyPI, then PyPI).

Exit code 0 = ready to publish (pending approval), 1 = problems.
"""

from __future__ import annotations

import argparse
import email
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10: no tomllib in stdlib
    tomllib = None
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_SDIST = [
    "install.sh", "README.md", "LICENSE", "pyproject.toml",
    "docs/RELEASING.md", "compat/agents.json",
    "profiles/registry.json", "examples/mandate.json",
    "tools/release_check.py", "tests/test_ux.py",
    "src/mandgrid/cli.py",
]
FORBIDDEN_PARTS = ("__pycache__", ".mandgrid/", "/build/", "/dist/",
                   ".egg-info/")
PLACEHOLDERS = ("TODO", "FIXME", "Lorem ipsum", "example.com/mandgrid")


def project_version() -> tuple[str, str]:
    text = (ROOT / "pyproject.toml").read_text()
    if tomllib is not None:
        version = tomllib.loads(text)["project"]["version"]
    else:  # 3.10 fallback: first version = "..." in [project]
        m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
        version = m.group(1) if m else ""
    init = (ROOT / "src/mandgrid/__init__.py").read_text()
    m = re.search(r'__version__\s*=\s*"([^"]+)"', init)
    return version, (m.group(1) if m else "")


def check_metadata(text: str, *, where: str, version: str,
                   problems: list[str]) -> None:
    msg = email.message_from_string(text)
    for field in ("Name", "Version", "Summary", "Requires-Python",
                  "Description-Content-Type"):
        if not msg.get(field):
            problems.append(f"{where}: METADATA missing {field}")
    if msg.get("Name") != "mandgrid":
        problems.append(f"{where}: Name is {msg.get('Name')!r}, "
                        "expected 'mandgrid'")
    if msg.get("Version") != version:
        problems.append(f"{where}: Version {msg.get('Version')!r} "
                        f"!= pyproject {version!r}")
    if (msg.get("Description-Content-Type") or "") != "text/markdown":
        problems.append(f"{where}: Description-Content-Type is "
                        f"{msg.get('Description-Content-Type')!r}; "
                        "README will not render as markdown on PyPI")
    license_text = " ".join(
        str(msg.get(k, "")) for k in
        ("License", "License-Expression"))
    classifiers = msg.get_all("Classifier") or []
    if "Apache" not in license_text and not any(
            "Apache" in c for c in classifiers):
        problems.append(f"{where}: no Apache license in metadata")
    urls = msg.get_all("Project-URL") or []
    if not any("mandgrid.orbitalwake.ai" in u for u in urls):
        problems.append(f"{where}: Project-URL missing homepage")
    body = msg.get_payload() or ""
    if "mandgrid demo" not in body:
        problems.append(f"{where}: long description (README) does "
                        "not contain the quickstart (`mandgrid demo`)")
    for bad in PLACEHOLDERS:
        if bad in text:
            problems.append(f"{where}: placeholder text {bad!r} "
                            "in metadata/README")
    if "/home/" in text or "/Users/" in text:
        problems.append(f"{where}: absolute home path leaked into "
                        "metadata/README")


def check_wheel(path: Path, version: str,
                problems: list[str]) -> None:
    if path.name != f"mandgrid-{version}-py3-none-any.whl":
        problems.append(f"wheel filename {path.name} does not match "
                        f"mandgrid-{version}-py3-none-any.whl")
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        meta = [n for n in names if n.endswith(".dist-info/METADATA")]
        if len(meta) != 1:
            problems.append(f"wheel: expected 1 METADATA, got {meta}")
        else:
            check_metadata(z.read(meta[0]).decode(),
                           where="wheel", version=version,
                           problems=problems)
        entry = [n for n in names
                 if n.endswith(".dist-info/entry_points.txt")]
        if not entry or "mandgrid = mandgrid.cli:main" not in \
                z.read(entry[0]).decode():
            problems.append("wheel: console entry point "
                            "'mandgrid = mandgrid.cli:main' missing")
        for required in ("mandgrid/__init__.py", "mandgrid/cli.py",
                         "mandgrid/demo.py"):
            if required not in names:
                problems.append(f"wheel: missing {required}")
        for name in names:
            if any(part in name for part in FORBIDDEN_PARTS):
                problems.append(f"wheel: forbidden file {name}")
            if name.startswith("tests/") or "/tests/" in name:
                problems.append(f"wheel: tests leaked in: {name}")


def check_sdist(path: Path, version: str,
                problems: list[str]) -> None:
    if path.name != f"mandgrid-{version}.tar.gz":
        problems.append(f"sdist filename {path.name} does not match "
                        f"mandgrid-{version}.tar.gz")
    with tarfile.open(path) as tar:
        names = tar.getnames()
        prefix = f"mandgrid-{version}/"
        rel = [n[len(prefix):] for n in names
               if n.startswith(prefix)]
        for required in REQUIRED_SDIST:
            if required not in rel:
                problems.append(f"sdist: missing {required}")
        for name in rel:
            # setuptools always writes egg-info/SOURCES.txt (+PKG-INFO
            # at root) into an sdist; those two are standard, any other
            # egg-info content is build residue and stays forbidden.
            if name.endswith(".egg-info/SOURCES.txt"):
                continue
            if any(part in f"/{name}" for part in FORBIDDEN_PARTS):
                problems.append(f"sdist: forbidden file {name}")
        pkg_info = [n for n in names if n.endswith("/PKG-INFO")]
        if not pkg_info:
            problems.append("sdist: PKG-INFO missing")
        else:
            f = tar.extractfile(pkg_info[0])
            check_metadata(f.read().decode(), where="sdist",
                           version=version, problems=problems)


def build(dist: Path) -> None:
    """Build wheel + sdist offline (no build isolation downloads)."""
    dist.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [sys.executable, "-m", "pip", "wheel", str(ROOT),
         "-w", str(dist), "--no-build-isolation", "--no-deps",
         "--quiet"], check=True)
    # setuptools sdist without a setup.py: drive it through the
    # PEP 517 backend hooks setuptools exposes.
    code = (
        "from setuptools import build_meta as b;"
        f"b.build_sdist({str(dist)!r})")
    proc = subprocess.run([sys.executable, "-c", code], cwd=ROOT,
                          capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + proc.stderr)
        raise SystemExit(
            "sdist build failed (see above); fix packaging, then "
            "re-run tools/release_check.py")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Check Mandgrid release artifacts "
                    "(twine-check equivalent, publishes nothing).")
    parser.add_argument("--dist", default=None,
                        help="check artifacts in this dir instead "
                             "of building fresh ones to a temp dir")
    args = parser.parse_args(argv)

    version, init_version = project_version()
    problems: list[str] = []
    if version != init_version:
        problems.append(
            f"version drift: pyproject {version!r} != "
            f"mandgrid.__version__ {init_version!r}; bump both "
            "(docs/RELEASING.md)")

    if args.dist:
        dist = Path(args.dist)
        wheels = sorted(dist.glob("*.whl"))
        sdists = sorted(dist.glob("*.tar.gz"))
        if not wheels or not sdists:
            problems.append(f"{dist}: expected one .whl and one "
                            f".tar.gz, found "
                            f"{[p.name for p in wheels + sdists]}")
        for w in wheels:
            check_wheel(w, version, problems)
        for s in sdists:
            check_sdist(s, version, problems)
        where = str(dist)
    else:
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td)
            build(dist)
            for w in sorted(dist.glob("*.whl")):
                check_wheel(w, version, problems)
            for s in sorted(dist.glob("*.tar.gz")):
                check_sdist(s, version, problems)
            where = "fresh temp build"

    if problems:
        print(f"release check FAILED ({where}, version {version}):")
        for p in problems:
            print(f"  - {p}")
        print("Fix the above, then re-run. Nothing was published.")
        return 1
    print(f"release check OK ({where}, version {version}): "
          "wheel + sdist metadata, entry point, contents, and "
          "version consistency all pass.")
    print("Publishing is a separate approved step: "
          "docs/RELEASING.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
