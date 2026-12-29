# Releasing Mandgrid (PyPI + install script)

Status: **prepared, not published.** Nothing in this document has
been executed against PyPI. Publishing, hosting the install script,
and any announcement each need explicit approval first (see
"Approval gates"). This file exists so release day is mechanical:
build → check → TestPyPI → smoke test → PyPI → verify → announce.

## Approval gates (before any step below)

1. **Publish decision**: replace public repo/landing with the
   execution-substrate positioning, publish to PyPI, post Show HN.
   (Currently: keep polishing; public assets still show the old
   Action Firewall wedge.)
2. **PyPI account**: account ownership, 2FA, and ideally Trusted
   Publishing (OIDC from GitHub Actions) instead of a long-lived
   API token. Re-check the `mandgrid` name is still unclaimed on
   PyPI/npm immediately before publishing.
3. **Install-script hosting**: `https://mandgrid.orbitalwake.ai/install`
   must serve `install.sh` (Cloudflare Pages route/redirect), over
   HTTPS, with the exact bytes reviewed. Consider also publishing
   a SHA-256 of the script on the landing page.
4. **Trademark**: formal clearance for "Mandgrid" before major
   public investment (not done yet).

## Version bump (two places, must match)

- `pyproject.toml` → `version`
- `src/mandgrid/__init__.py` → `__version__`

`tools/release_check.py` fails if they drift.

## Build + check (offline-capable)

```bash
cd product
python3 tools/release_check.py          # builds wheel+sdist to a
                                        # temp dir, checks metadata,
                                        # entry point, contents
python3 -m pip install --upgrade build twine   # release machine only
python3 -m build                        # dist/*.whl + dist/*.tar.gz
python3 -m twine check dist/*           # authoritative metadata check
python3 tools/release_check.py --dist dist
```

Expected artifacts (version 0.2.0):
`mandgrid-0.2.0-py3-none-any.whl` (pure Python, zero dependencies)
and `mandgrid-0.2.0.tar.gz` (includes `install.sh`, docs, compat,
profiles, examples, tools, tests via `MANIFEST.in`).

## First-run measurement (local wheel, pre-publish proof)

```bash
python3 -m pip wheel . -w dist --no-deps
python3 tools/measure_first_run.py --wheel dist/mandgrid-0.2.0-py3-none-any.whl
python3 tools/measure_first_run.py --wheel dist/mandgrid-0.2.0-py3-none-any.whl --install-script
```

Targets (UX-DESIGN §5): install+demo ≤ 60s in 2 commands;
install+first `mandgrid run` ≤ 180s, zero config files written by
the user. Record the numbers in the moat-loop LOG.

## TestPyPI first (never skip)

```bash
python3 -m twine upload --repository testpypi dist/*
python3 -m venv /tmp/mandgrid-smoke && /tmp/mandgrid-smoke/bin/pip install \
  --index-url https://test.pypi.org/simple/ mandgrid
/tmp/mandgrid-smoke/bin/mandgrid --version
/tmp/mandgrid-smoke/bin/mandgrid demo
```

Check the TestPyPI project page renders the README (markdown),
license, and URLs correctly. Fix rendering there, not on PyPI —
PyPI versions are immutable.

## Publish to PyPI

```bash
python3 -m twine upload dist/*
# or, with Trusted Publishing configured, tag and let CI upload:
#   git tag v0.2.0 && git push origin v0.2.0
```

Then host `install.sh` at `https://mandgrid.orbitalwake.ai/install`
and verify from a clean machine/VM, both paths:

```bash
pip install mandgrid && mandgrid demo
curl -fsSL https://mandgrid.orbitalwake.ai/install | sh && mandgrid demo
mandgrid run -- claude    # in a real project, real agent
```

Smoke matrix before announcing: Linux x86_64 with bubblewrap,
Linux without bubblewrap (Landlock/plain messaging), macOS arm64
(seatbelt — run `tools/macos_verify.py`; do not claim the boundary
until it passes on real hardware), Python 3.10 and 3.13.

## If something is wrong after upload

- PyPI files cannot be replaced. Yank the bad version
  (`twine` cannot yank; use the PyPI web UI), fix, bump the patch
  version in both places, rebuild, re-check, re-upload.
- The install script can be fixed in place at its URL; pin
  `MANDGRID_VERSION` in it only if a bad release must be avoided.
- Announce (Show HN etc.) only after `pip install mandgrid`
  works from a clean environment — the quickstart's first line
  must never be dead.
