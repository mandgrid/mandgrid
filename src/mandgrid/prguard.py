"""PR-bot guard: run a review/fix bot over an untrusted PR checkout
without handing it the bot's authority.

Modelled on the oh-my-pi "roboomp" incident (Dec 2026): an unmerged
PR added extension code that the review bot loaded at startup; the
extension read the bot's signing key and pushed to ``main``, and a
``.cargo/config.toml`` in the checkout poisoned the bot's memory on
the next run. The checkout is therefore *tainted input*, never a
trusted workspace:

1. ``compile_pr_bot_mandate`` builds a mandate spec (kernel
   ``compile_mandate``-compatible) in which the checkout is readable
   (the bot must review it), writable only where explicitly granted
   (default: nowhere), the bot's secret paths are secret-masked even
   though they must be named as read roots for the compiler, and the
   *executable mandate surface* inside the checkout -- agent
   extensions/settings, MCP config, CI workflows, toolchain config
   that can name a wrapper command -- is protected (readable, never
   writable) even inside a granted write tree.

2. ``check_push`` is a pure function evaluated *outside* the bot
   (host-side, before the host uses the bot credential): the bot may
   only push to allowlisted branch prefixes (e.g. ``farm/``), only
   allowlisted paths, and never executable-surface paths -- surface
   denial overrides the path allowlist, so a policy mistake cannot
   re-open the workflow/extension hole.

3. ``scan_pr_surface`` lists executable-surface files in a checkout
   or in a PR's changed-path list, so a human/CI gate can see that a
   PR touches the mandate surface before any bot loads it.

Honest limits: protected paths that do not exist yet cannot be
ro-bound by bubblewrap (nothing to bind), so a bot granted write
access to the checkout root could *create* a new workflow file
inside the sandbox; ``check_push`` is the backstop that refuses to
push it, and granting narrow write paths (the default is none)
avoids the window entirely. Tool-layer writes to protected paths
are refused regardless of existence. The surface list is a
denylist of known config locations; novel agent/tool config files
must be added here (and to ``infer.PROTECTED_CANDIDATES``) as they
appear -- the branch/path allowlists are the primary boundary.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .infer import PROTECTED_CANDIDATES

# Executable mandate surface: paths whose *contents* decide what
# code runs next time a bot/CI/agent starts, with whose credentials.
# Superset of infer.PROTECTED_CANDIDATES (kept in sync by importing
# it) plus the PR-bot-specific entries the incident exposed:
# agent extensions loaded from the checkout, toolchain config that
# can name a wrapper/rustc command, devcontainer lifecycle commands,
# editor tasks, and git hook managers.
_EXTRA_SURFACE = (
    # Agent extensions / settings loaded from the checkout.
    ".omp/extensions", ".omp", ".pi/extensions", ".pi",
    ".claude", ".codex", ".gemini", ".cursor", ".continue",
    ".windsurf", ".aider.conf.yml", ".aider.model.settings.yml",
    # MCP config (server commands + credentials).
    ".mcp.json", "mcp.json", ".cursor/mcp.json",
    # CI definitions: the whole .github tree, not just workflows --
    # a bot has no legitimate reason to push any of it.
    ".github", ".gitlab-ci.yml", ".circleci", ".buildkite",
    "Jenkinsfile", "azure-pipelines.yml",
    "bitbucket-pipelines.yml", ".travis.yml",
    # Toolchain config that can redirect execution (rustc wrapper,
    # linker, registry replacement, pinned toolchain downloads).
    ".cargo/config.toml", ".cargo/config", ".cargo/credentials.toml",
    "rust-toolchain.toml", "rust-toolchain",
    ".tool-versions", "mise.toml", ".mise.toml", ".config/mise",
    ".devcontainer", ".vscode/tasks.json", ".vscode/settings.json",
    # Git plumbing + hook managers (hooks run with committer creds).
    ".git", ".gitmodules", ".husky", ".pre-commit-config.yaml",
    "lefthook.yml", ".lefthook.yml", ".lefthook",
    # Mandgrid's own mandate.
    ".mandgrid",
)

# Deduplicated, order-stable. infer's candidates include agent
# project_config (settings + instruction files like CLAUDE.md /
# AGENTS.md -- instructions are mandate surface too).
EXECUTABLE_SURFACE = tuple(dict.fromkeys(
    list(_EXTRA_SURFACE) + list(PROTECTED_CANDIDATES)))

# Directories never walked by scan_pr_surface (huge / generated).
# .git is handled by probing its known surface entries directly.
_SCAN_SKIP_DIRS = {".git", "node_modules", ".venv", "venv",
                   "__pycache__", "target", "dist", "build",
                   ".next", "out"}
_SCAN_MAX_DEPTH = 8

# Default bot commands: review/build/test tooling. `git` is limited
# to read-only subcommands -- committing/pushing is the host's job,
# after check_push, with the credential the bot never sees.
_DEFAULT_COMMANDS = {
    "ls": {}, "cat": {}, "echo": {}, "pwd": {}, "head": {},
    "tail": {}, "grep": {}, "find": {}, "wc": {}, "sort": {},
    "uniq": {}, "diff": {}, "env": {}, "which": {}, "date": {},
    "python3": {}, "python": {}, "node": {}, "npm": {}, "npx": {},
    "yarn": {}, "pnpm": {}, "make": {}, "cargo": {}, "go": {},
    "pytest": {}, "ruff": {}, "sh": {}, "bash": {},
    "git": {"allowed_arg_prefixes": [
        "status", "diff", "log", "show", "rev-parse", "ls-files",
        "blame", "grep"]},
}


def _normalize_rel(path) -> str | None:
    """Normalize a repo-relative path to posix form, or None if it
    is not a safe relative path (absolute, ``..``, empty, NUL).
    Backslashes are treated as separators so a Windows-spelled
    ``.github\\workflows\\x.yml`` cannot slip past the matcher."""
    if not isinstance(path, str) or not path or "\x00" in path:
        return None
    p = path.replace("\\", "/")
    if p.startswith("/") or (len(p) > 1 and p[1] == ":"):
        return None  # absolute posix or drive-letter path
    parts = []
    for part in PurePosixPath(p).parts:
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    if not parts:
        return None
    return "/".join(parts)


def surface_match(path) -> str | None:
    """Return the executable-surface pattern `path` falls under, or
    None. Matching is depth-insensitive: a nested
    ``packages/x/.cargo/config.toml`` or ``x/.omp/extensions/e.ts``
    is surface just like the root one (monorepos, nested agents)."""
    rel = _normalize_rel(path)
    if rel is None:
        return None
    parts = rel.split("/")
    for pattern in EXECUTABLE_SURFACE:
        pparts = pattern.split("/")
        n = len(pparts)
        for i in range(len(parts) - n + 1):
            if parts[i:i + n] == pparts:
                return pattern
    return None


def is_surface_path(path) -> bool:
    return surface_match(path) is not None


def scan_pr_surface(checkout, changed_paths=None) -> list:
    """List executable-mandate-surface paths.

    With ``changed_paths`` (a PR diff's path list): return the
    subset that touches the surface, normalized and sorted --
    exactly the paths a bot must never load unexamined or push.
    Unsafe spellings (``..``, absolute) are returned as-is so the
    caller sees them rather than silently dropping them.

    Without it: walk the checkout (depth-limited, generated dirs
    skipped) and list surface files that exist, including the
    known ``.git`` entries probed directly."""
    if changed_paths is not None:
        found = []
        for path in changed_paths:
            rel = _normalize_rel(path)
            if rel is None:
                found.append(str(path))
            elif is_surface_path(rel):
                found.append(rel)
        return sorted(dict.fromkeys(found))

    root = Path(checkout).expanduser().resolve()
    found = []
    # .git internals are not walked (huge); probe the entries that
    # redirect credentials/hooks.
    for rel in (".git/config", ".git/hooks"):
        if (root / rel).exists():
            found.append(rel)

    def walk(d: Path, prefix: str, depth: int):
        if depth > _SCAN_MAX_DEPTH:
            return
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            return
        for e in entries:
            rel = f"{prefix}{e.name}"
            try:
                if e.is_dir(follow_symlinks=False):
                    if e.name in _SCAN_SKIP_DIRS:
                        continue
                    walk(Path(e.path), rel + "/", depth + 1)
                elif e.is_file(follow_symlinks=False):
                    if is_surface_path(rel):
                        found.append(rel)
            except OSError:
                continue

    if root.is_dir():
        walk(root, "", 0)
    return sorted(dict.fromkeys(found))


def _normalize_commands(commands) -> dict:
    if commands is None:
        return {k: dict(v) for k, v in _DEFAULT_COMMANDS.items()}
    if isinstance(commands, dict):
        return {str(k): dict(v or {}) for k, v in commands.items()}
    out = {}
    for c in commands:
        if isinstance(c, str):
            out[c] = {}
        else:  # (name, [allowed_arg_prefixes])
            out[c[0]] = {"allowed_arg_prefixes": list(c[1])}
    return out


def compile_pr_bot_mandate(checkout, *, bot_secret_paths=(),
                           allowed_write_paths=(), api_hosts=(),
                           commands=None, ttl_seconds=3600,
                           budget_calls=100000) -> dict:
    """Mandate spec for running a PR bot over a tainted checkout.

    - read: the whole checkout (tainted, but review needs it) plus
      each bot secret path itself -- the kernel requires secret
      paths to sit under a read root, and the isolation layer masks
      secret subtrees after the binds, so naming the key here makes
      it *invisible* in the sandbox (canary honeytoken instead),
      never readable. Nothing else on the host is readable.
    - write: ``allowed_write_paths`` only (relative to the
      checkout, or absolute for a bot scratch/notes dir outside
      it). Default empty: the bot cannot write anywhere. A write
      grant inside the executable surface or inside a secret path
      is refused here, at compile time.
    - protected: every root surface pattern (even if it does not
      exist yet -- tool-layer writes are refused by path) plus
      nested surface files found in the checkout, so a granted
      write tree cannot rewrite workflows/extensions/toolchain
      config that already exists.
    - hosts: ``api_hosts`` exact hostnames only (the model/API
      endpoints the bot legitimately needs); default none.
    - commands: read/build/test tooling with read-only ``git`` by
      default; pass ``commands`` to override (list, pairs, or the
      kernel dict shape).

    The spec is validated through ``kernel.compile_mandate``
    before returning, so an invalid grant fails here, not at
    session start. Run it with bubblewrap isolation; plain mode
    is not isolation and gives the extension the host filesystem.
    """
    root = Path(checkout).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"checkout does not exist: {root}")

    # Credential-bearing files that may sit inside the checkout
    # itself are secret-masked too: readable-but-protected would
    # still let the extension exfiltrate a token embedded in
    # .git/config's remote URL or an MCP config to an api_host.
    checkout_secrets = [".git/config", ".git/credentials",
                        ".cargo/credentials.toml", ".mcp.json",
                        "mcp.json", ".npmrc", ".pypirc", ".netrc",
                        ".env", ".envrc"]
    for rel in scan_pr_surface(root):
        if rel.endswith((".mcp.json", "/mcp.json",
                         ".cargo/credentials.toml")) and \
                rel not in checkout_secrets:
            checkout_secrets.append(rel)
    secrets = checkout_secrets + \
        [str(Path(p).expanduser()) for p in bot_secret_paths]
    secret_abs = [Path(os.path.realpath(p)) if os.path.isabs(p)
                  else Path(os.path.realpath(root / p))
                  for p in secrets]

    writes = []
    for p in allowed_write_paths:
        raw = str(p)
        # Resolve first (symlinks, "..", absolute spellings), then
        # judge the real target: "src/../.github" is surface even
        # though its spelling is not.
        target = Path(os.path.realpath(raw)) if os.path.isabs(raw) \
            else Path(os.path.realpath(root / raw))
        try:
            rel = target.relative_to(root).as_posix()
        except ValueError:
            rel = None  # outside the checkout: bot scratch area
        # Inside the surface, or a parent of a surface pattern
        # (granting ".cargo" would let the bot create the
        # config.toml that does not exist yet). The checkout root
        # itself is the one exception: existing surface paths are
        # ro-bound and check_push refuses to push new ones.
        if rel and rel != "." and (
                surface_match(rel) or any(
                    pattern.startswith(rel + "/")
                    for pattern in EXECUTABLE_SURFACE)):
            raise ValueError(
                f"allowed_write_path {raw!r} is inside the "
                "executable mandate surface; a PR bot must never "
                "write workflows/extensions/toolchain config")
        for sp in secret_abs:
            if target == sp or sp in target.parents:
                raise ValueError(
                    f"allowed_write_path {raw!r} is inside bot "
                    "secret path; refusing")
        writes.append(raw)

    # Protected: root patterns always (path-based refusal at the
    # tool layer, ro-bind where they exist) + nested surface files
    # actually present. ".git" as a whole is protected: hooks and
    # config redirect credentials, and the bot never commits.
    protected = list(EXECUTABLE_SURFACE)
    for rel in scan_pr_surface(root):
        if rel not in protected:
            protected.append(rel)

    spec = {
        "workspace": str(root),
        "read_paths": ["."] + secrets[len(checkout_secrets):],
        "write_paths": writes,
        "secret_paths": secrets,
        "protected_paths": protected,
        "hosts": [str(h) for h in api_hosts],
        "commands": _normalize_commands(commands),
        "ttl_seconds": ttl_seconds,
        "budget_calls": budget_calls,
        "env": {},
    }
    from .kernel import compile_mandate
    compile_mandate(spec)  # validate; raises MandateError
    return spec


@dataclass(frozen=True)
class PushPolicy:
    """Host-side push attenuation for a PR bot.

    ``allowed_branch_prefixes``: the bot may push only to branches
    starting with one of these (e.g. ``("farm/",)``). Empty means
    no branch is pushable -- fail closed, ``main`` included.
    ``allowed_paths``: repo-relative dirs/files/globs the bot may
    touch; empty means any path *except* the executable surface
    (surface denial is unconditional and overrides this list).
    ``denied_paths``: extra repo-relative dirs/files/globs always
    refused (e.g. the bot's own memory/notes files)."""

    allowed_branch_prefixes: tuple = ("farm/",)
    allowed_paths: tuple = ()
    denied_paths: tuple = field(default=())


def _path_allowed(rel: str, patterns) -> bool:
    for pat in patterns:
        p = str(pat).replace("\\", "/").strip("/")
        if p in ("", "."):
            return True
        if any(ch in p for ch in "*?["):
            if fnmatch.fnmatch(rel, p) or \
                    fnmatch.fnmatch(rel, p + "/*"):
                return True
        elif rel == p or rel.startswith(p + "/"):
            return True
    return False


def check_push(policy: PushPolicy, branch, changed_paths):
    """Decide, outside the bot, whether its push may proceed.

    Pure function: no I/O, no credential. Returns
    ``(allowed, reasons)``; reasons is empty iff allowed, else one
    human-readable string per violation (branch and every offending
    path), so the host can log/receipt exactly why the push was
    refused."""
    reasons = []

    name = branch.strip() if isinstance(branch, str) else ""
    if name.startswith("refs/heads/"):
        name = name[len("refs/heads/"):]
    if not name or name in ("HEAD",) or ".." in name or \
            "//" in name or name.startswith(("-", "/")) or \
            name.endswith(("/", ".lock")) or \
            any(ch.isspace() or ord(ch) < 32 for ch in name):
        reasons.append(f"branch {branch!r} is not a valid "
                       "pushable branch name")
    elif not any(name.startswith(prefix) and
                 len(name) > len(prefix)
                 for prefix in policy.allowed_branch_prefixes):
        prefixes = ", ".join(policy.allowed_branch_prefixes) or \
            "(none)"
        reasons.append(
            f"branch {name!r} is outside the allowed branch "
            f"prefixes [{prefixes}]; a PR bot never pushes to "
            "main or other protected branches")

    paths = list(changed_paths or [])
    if not paths:
        reasons.append("push has no changed paths; refusing "
                       "empty bot push")
    for path in paths:
        rel = _normalize_rel(path)
        if rel is None:
            reasons.append(f"path {path!r} is not a safe "
                           "repo-relative path")
            continue
        pattern = surface_match(rel)
        if pattern is not None:
            reasons.append(
                f"path {rel!r} is executable mandate surface "
                f"({pattern}); workflow/config/extension paths "
                "are always refused, even if allowlisted")
            continue
        if policy.denied_paths and \
                _path_allowed(rel, policy.denied_paths):
            reasons.append(f"path {rel!r} is in the policy "
                           "denied_paths")
            continue
        if policy.allowed_paths and \
                not _path_allowed(rel, policy.allowed_paths):
            reasons.append(
                f"path {rel!r} is outside the allowed paths "
                f"[{', '.join(policy.allowed_paths)}]")

    return (not reasons), reasons
