"""OS-level isolation for shell/tool execution.

Verified on the development VM (Linux, kernel 7.0, root in a container):

- **bubblewrap** (primary): user/mount/net/ipc/uts namespaces. Only the
  mandate's read paths (read-only bind), write paths (read-write bind)
  and system dirs exist inside. Secret paths are masked *after* the
  binds with a tmpfs (or /dev/null for files), so a mandate like
  ``read=["."], secrets=["secrets"]`` does not leak the secret subtree
  through the parent bind. Hardlinks to secret inodes found under the
  bound trees are masked the same way. When a CanaryMonitor is
  attached (the session default), secret/protected paths are
  instead overlaid with a canary tree -- fake honeytoken secret
  files, writable protected copies -- so failed attempts become
  visible host-side (mandgrid.canary); the mask above is the
  canary=False / MCP-sub-mandate behavior. Network namespace has no
  interfaces: egress is physically impossible from shell; HTTP must go
  through the host-side egress proxy.
  /proc is mounted when the host permits it (pid namespace only).
  Where mounting is denied (this container), a wrapped agent still
  needs /proc/self/exe -- codex refuses to load config without it,
  measured live -- so a minimal fake /proc (self/exe symlink to the
  agent binary, nothing else) is bind-mounted instead. Host /proc
  is never bound: it would expose other processes.
- **Landlock** (fallback, ABI 8 on the test VM): filesystem rules via
  ctypes syscalls, applied in a launcher process before exec. Landlock
  rules are additive-only, so a read root containing a secret subtree
  (or a hardlink to a secret inode) is expanded into per-child grants
  that exclude the secret parts. TCP connect/bind are denied wholesale
  (ABI >= 4 net rules with no port rules). UDP is not covered.
- **seatbelt** (macOS): ``/usr/bin/sandbox-exec`` with a generated
  SBPL profile (deny-default; mandate read/write roots, secret and
  protected subtrees denied after the grants, network outbound only
  to the host-side egress/MCP forwarder ports on localhost). Paths
  are passed as ``-D`` parameters, never interpolated into profile
  text. sandbox-exec/SBPL are deprecated and undocumented for third
  parties (Apple points at App Sandbox, which cannot confine an
  arbitrary CLI/agent process), but the binary still ships and
  major coding agents build on it. **Not yet verified on real Mac
  hardware** -- this code was written and unit-tested on Linux;
  ``tools/macos_verify.py`` is the on-Mac verification harness and
  must pass before seatbelt is claimed as a boundary. Known
  structural gaps vs bubblewrap: secret paths are denied (EPERM),
  not invisible; hardlink aliases are path-invisible to Seatbelt,
  so the kernel refuses shell calls when a secret hardlink exists
  in the granted trees (same posture as plain); metadata access is
  restricted to system/granted roots and their ancestors.
- **windows** (MXC ProcessContainer): mandate -> MXC 1.0.0 JSON
  config generation only (``windows_mxc_config``); secret
  subtrees become ``deniedPaths``, egress is deny-by-default
  with exact-host access only via the host-side relay as
  networkProxy. **Not verified on Windows hardware and not
  wired into the Runner**; ``tools/windows_verify.py`` is the
  on-Windows harness. ``best_runner()`` never selects it yet.
- **plain** (last resort): env scrub + cwd jail only. This is *not*
  isolation; it is reported as ``isolation="plain"`` in results so
  callers can refuse it. The kernel additionally refuses shell calls
  under plain when a hardlink to a secret inode exists in the bound
  trees or secret-labeled stdin is supplied, since neither can be
  contained without an OS boundary.

All backends run under rlimits (CPU, file size, process count, open
files, no core dumps) and captured output is capped, so a runaway
agent cannot exhaust host memory/disk through the executor.

Detection is empirical: each backend is probed with a real trivial
command at first use, not assumed from ``which``.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import socket
import stat as _stat
import tempfile
import subprocess
import sys
import threading
import time
from pathlib import Path

_SYSTEM_RO = ("/usr", "/etc")
_SYSTEM_LINKS = (("usr/bin", "/bin"), ("usr/lib", "/lib"),
                 ("usr/lib64", "/lib64"), ("usr/sbin", "/sbin"))

def _ephemeral_home_dir() -> Path:
    """Ephemeral agent home, deliberately NOT under the system temp dir.

    Real agents distrust a home under /tmp: codex (measured live,
    0.164) refuses to create its PATH-alias helper binaries there
    ("Refusing to create helper binaries under temporary dir"),
    so the wrapped agent starts degraded with a warning on every
    run. The per-user cache dir is the conventional home for
    disposable per-run state and is not world-writable; fall back
    to the temp dir only when no cache dir can be created.
    """
    cache = os.environ.get("XDG_CACHE_HOME")
    base = (Path(cache) if cache else Path.home() / ".cache") \
        / "mandgrid" / "homes"
    try:
        base.mkdir(parents=True, exist_ok=True)
        os.chmod(base.parent, 0o700)
        os.chmod(base, 0o700)
        home = Path(tempfile.mkdtemp(prefix="home-", dir=base))
    except OSError:
        home = Path(tempfile.mkdtemp(prefix="mandgrid-home-"))
    os.chmod(home, 0o700)
    return home


_FORWARDER = Path(__file__).resolve().parent / "_egress_forwarder.py"
_LANDLOCK_EXEC = Path(__file__).resolve().parent / "_landlock_exec.py"


def _agent_binary(caps, expose_secrets: bool) -> Path | None:
    """The wrapped agent binary to make visible, or None.

    Agents are commonly installed outside the system binds
    (~/.local/bin, /opt/...): without this the wrapped command is
    rc 127 inside the sandbox even though it exists on the host
    (measured live with codex at /opt/hatch-image/bin/codex).
    Only the single file is exposed, read-only, at its host path
    (where PATH lookup lands). Skipped when already visible via
    system/read/write binds, and refused under a secret path --
    binding it would make a secret file readable as a program.
    A binary under a write root is already visible (and already
    agent-writable unsandboxed-equivalent); no extra bind."""
    binary = getattr(caps, "agent_binary", None)
    if binary is None:
        return None
    binary = Path(binary)
    if not binary.is_file():
        return None
    if not expose_secrets and any(
            binary == Path(s) or Path(s) in binary.parents
            for s in caps.secret_paths):
        return None
    visible = [Path(d) for d in _SYSTEM_RO] + \
        [Path(p) for p in caps.read_paths + caps.write_paths]
    if any(binary == v or v in binary.parents for v in visible):
        return None
    return binary


def agent_install_root(binary) -> Path | None:
    """Install tree that must accompany a multi-file agent binary.

    Measured live 2026-12-29 with real installs: a single-file bind
    breaks every agent whose entry point loads siblings --
    Gemini CLI (npm bundle chunks resolved relative to the entry
    file), Cursor CLI (wrapper script execs a sibling ``node``),
    Aider (venv console script, shebang points at the venv python).
    Binding only the file at its PATH location also breaks
    ``realpath $0`` / module-URL resolution, so the tree is bound
    read-only at its real location and the PATH entry becomes a
    symlink to the real file.

    Detection is deliberately narrow -- never a shared bin dir:
    an npm package dir under ``node_modules`` (scoped or not), a
    Python venv root (``pyvenv.cfg`` ancestor, covers pipx/uv
    tool installs), or a versioned install dir
    (``.../versions/<ver>/<file>``, Cursor / Claude native).
    Anything else returns None and keeps the single-file bind."""
    real = Path(os.path.realpath(binary))
    parts = real.parts
    if "node_modules" in parts:
        i = len(parts) - 1 - parts[::-1].index("node_modules")
        # package = next component, plus one more for @scope/name;
        # the entry file must live inside the package, not be it.
        depth = i + (3 if i + 1 < len(parts)
                      and parts[i + 1].startswith("@") else 2)
        if len(parts) > depth:
            return Path(*parts[:depth])
        return None
    for parent in list(real.parents)[:6]:
        if (parent / "pyvenv.cfg").is_file():
            return parent
    if len(parts) >= 3 and parts[-3] == "versions":
        return real.parent
    return None


def _agent_install(caps, expose_secrets: bool):
    """(declared_path, install_root|None) to expose, or (None, None).

    The root is refused when it would expose a secret path (root
    contains or sits under one) or is already visible; then the
    caller falls back to the single-file bind."""
    binary = _agent_binary(caps, expose_secrets)
    if binary is None:
        return None, None
    root = agent_install_root(binary)
    if root is None or not root.is_dir():
        return binary, None
    if not expose_secrets and any(
            root == Path(s) or Path(s) in root.parents
            or root in Path(s).parents
            for s in caps.secret_paths):
        return binary, None
    visible = [Path(d) for d in _SYSTEM_RO] + \
        [Path(p) for p in caps.read_paths + caps.write_paths]
    if any(root == v or v in root.parents for v in visible):
        return binary, None
    return binary, root


_proc_mountable_cache: bool | None = None
_fake_proc_cache: dict[str, Path] = {}


def _proc_mountable() -> bool:
    """Can bwrap mount a fresh /proc here? (Denied in containers
    without the needed privileges; fine on a normal Linux host.)"""
    global _proc_mountable_cache
    if _proc_mountable_cache is None:
        _proc_mountable_cache = False
        if shutil.which("bwrap"):
            try:
                r = subprocess.run(
                    ["bwrap", "--unshare-all", "--dev", "/dev",
                     "--proc", "/proc", "--ro-bind", "/usr", "/usr",
                     "--symlink", "usr/bin", "/bin", "/bin/true"],
                    capture_output=True, timeout=10)
                _proc_mountable_cache = r.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                pass
    return _proc_mountable_cache


def _fake_proc(binary: Path) -> Path:
    """Minimal /proc shim: only self/exe -> the agent binary.

    Real agents resolve themselves via /proc/self/exe (codex:
    config load fails outright without it). Everything else a
    tool might read from /proc is absent, which tools already
    handle; host process info is never exposed. Cached per
    binary for the process lifetime (a symlink in a temp dir)."""
    key = str(binary)
    if key not in _fake_proc_cache:
        root = Path(tempfile.mkdtemp(prefix="mandgrid-proc-"))
        (root / "self").mkdir()
        (root / "self" / "exe").symlink_to(binary)
        _fake_proc_cache[key] = root
    return _fake_proc_cache[key]

_socat_cache: str | None = None
_socat_checked = False


def _socat_path() -> str | None:
    """Host socat under /usr (bound into the sandbox), or None.
    MANDGRID_NO_SOCAT=1 forces the Python forwarder (support/testing
    on machines where socat exists but misbehaves)."""
    if os.environ.get("MANDGRID_NO_SOCAT") == "1":
        return None
    global _socat_cache, _socat_checked
    if not _socat_checked:
        _socat_checked = True
        found = shutil.which("socat")
        if found and os.path.realpath(found).startswith("/usr/"):
            _socat_cache = os.path.realpath(found)
    return _socat_cache

MAX_STDOUT = 1 << 20          # 1 MiB captured stdout cap
MAX_STDERR = 1 << 18          # 256 KiB captured stderr cap
MAX_FILE_SIZE = 32 << 20      # RLIMIT_FSIZE
MAX_PROCESSES = 256           # RLIMIT_NPROC (not enforced for root)
MAX_OPEN_FILES = 256          # RLIMIT_NOFILE


# ---------------------------------------------------------------- scanning

def _secret_inode_info(caps):
    """(inodes, any_multi_link): (st_dev, st_ino) of every file under
    the secret paths, plus whether any of them has st_nlink > 1 (or
    an unknown link count, treated as multi-link).

    The multi-link flag is the hardlink-scan fast path: a hardlink
    to a secret file cannot exist unless that file's link count is
    at least 2, so when every secret file has exactly one link the
    bound trees provably contain no secret hardlink and the
    per-shell tree walk can be skipped entirely. Creating a
    hardlink bumps the count, so the next call re-checks and scans.
    Filesystems that report st_nlink as 0/unknown fall back to
    scanning (any_multi_link=True)."""
    return _inode_info(caps.secret_paths)


def _inode_info(paths):
    inodes = set()
    multi = False
    for sp in paths:
        stack = [str(sp)]
        while stack:
            path = stack.pop()
            try:
                st = os.stat(path)
            except OSError:
                continue
            if _stat.S_ISDIR(st.st_mode):
                try:
                    with os.scandir(path) as it:
                        stack.extend(e.path for e in it)
                except OSError:
                    continue
            elif _stat.S_ISREG(st.st_mode):
                inodes.add((st.st_dev, st.st_ino))
                if st.st_nlink != 1:
                    multi = True
    return inodes, multi


def secret_inodes(caps) -> set:
    """(st_dev, st_ino) of every file under the secret paths."""
    return _secret_inode_info(caps)[0]


def protected_inodes(caps) -> set:
    """(st_dev, st_ino) of every file under the protected paths.

    Path checks alone miss a hardlink alias in a write tree:
    writing through it modifies the protected file itself."""
    return _inode_info(caps.protected_paths)[0]


def _is_secret_path(path: Path, caps) -> bool:
    return any(path == s or s in path.parents for s in caps.secret_paths)


def _contains_secret(path: Path, caps) -> bool:
    """True if a secret path is `path` itself or lives beneath it."""
    return any(s == path or path in s.parents for s in caps.secret_paths)


def find_secret_hardlinks(caps, roots) -> list:
    """Files under `roots` (outside secret paths) sharing an inode with
    a secret file. Path-based labels/masks do not see these; inode
    identity does.

    Fast path: if no secret file has more than one link, no hardlink
    to it can exist anywhere, so the bound trees are not walked at
    all. This was the dominant per-shell cost on large trees
    (~80ms for 2,000 files on the dev VM, paid on every shell call).
    When a multi-link secret file does exist, the scan runs with
    os.scandir and deduplicated roots (read="." + write="." used to
    walk the same tree twice)."""
    inodes, multi = _secret_inode_info(caps)
    if not inodes or not multi:
        return []
    secret_strs = [str(s) for s in caps.secret_paths]

    def is_secret_str(p: str) -> bool:
        return any(p == s or p.startswith(s + "/") for s in secret_strs)

    # Dedupe roots and drop roots contained in another root.
    uniq = []
    for root in roots:
        r = str(root)
        if is_secret_str(r):
            continue
        if any(r == u or r.startswith(u + "/") for u in uniq):
            continue
        uniq = [u for u in uniq if not u.startswith(r + "/")]
        uniq.append(r)
    found = []
    for root in uniq:
        stack = [root]
        while stack:
            path = stack.pop()
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if _stat.S_ISLNK(st.st_mode):
                continue
            if _stat.S_ISDIR(st.st_mode):
                try:
                    with os.scandir(path) as it:
                        for entry in it:
                            if not is_secret_str(entry.path):
                                stack.append(entry.path)
                except OSError:
                    continue
            elif _stat.S_ISREG(st.st_mode):
                if (st.st_dev, st.st_ino) in inodes \
                        and not is_secret_str(path):
                    found.append(Path(path))
    return found


def _visible_paths(caps, expose_secrets: bool):
    """(read_binds, write_binds) for the sandbox.

    Read roots that *are* secret paths are dropped unless secrets are
    explicitly exposed. Read roots that merely *contain* a secret
    subtree are kept; the secret part is masked/expanded away by the
    backend-specific code below.
    """
    secrets = [str(p) for p in caps.secret_paths]
    reads = []
    for p in caps.read_paths:
        sp = str(p)
        if not expose_secrets and any(
                sp == s or sp.startswith(s + "/") for s in secrets):
            continue
        reads.append(sp)
    writes = [str(p) for p in caps.write_paths]
    return reads, writes


# ---------------------------------------------------------------- bubblewrap

def bwrap_argv(argv, caps, env, *, expose_secrets=False,
               read_only_writes=False, extra_binds=()):
    # extra_binds: (host_path, sandbox_path, writable) -- egress
    # socket, ephemeral agent home, mandgrid package for forwarder.
    reads, writes = _visible_paths(caps, expose_secrets)
    cmd = ["bwrap",
           "--unshare-all", "--die-with-parent", "--new-session",
           "--clearenv",
           "--dev", "/dev",
           "--tmpfs", "/tmp",
           "--tmpfs", str(caps.workspace)]
    if _proc_mountable():
        cmd += ["--proc", "/proc"]
    for d in _SYSTEM_RO:
        if Path(d).exists():
            cmd += ["--ro-bind", d, d]
    for target, link in _SYSTEM_LINKS:
        if os.path.islink(link):
            # /bin -> usr/bin etc.: recreate the symlink instead of
            # bind-mounting through it (4 fewer mounts per shell call,
            # same visible tree since /usr is already bound).
            cmd += ["--symlink", os.readlink(link), link]
        elif Path("/" + target).exists() and not Path(link).is_dir():
            cmd += ["--symlink", target, link]
        elif Path(link).exists():
            cmd += ["--ro-bind", link, link]
    for p in reads:
        if Path(p).exists():
            cmd += ["--ro-bind", p, p]
    for p in writes:
        Path(p).mkdir(parents=True, exist_ok=True)
        # Secret-labeled stdin: write trees become read-only so the
        # secret cannot be laundered into a file and re-read unlabeled.
        cmd += ["--ro-bind" if read_only_writes else "--bind", p, p]
    # Protected paths (CI config, .mandgrid, ...) stay readable but
    # become read-only even inside a writable tree.
    bound_rw = [Path(p) for p in reads + writes]
    for pp in getattr(caps, "protected_paths", ()):
        pp = Path(pp)
        if pp.exists() and any(pp == b or b in pp.parents
                                for b in bound_rw):
            cmd += ["--ro-bind", str(pp), str(pp)]
    if not expose_secrets:
        # Mask secret subtrees *after* the parent binds: a tmpfs over a
        # secret dir (or /dev/null over a secret file) shadows whatever
        # the parent bind exposed. Only mask paths that a bind actually
        # made visible; masking an unbound path would fail the mount.
        bound = [Path(p) for p in reads + writes]
        for sp in caps.secret_paths:
            sp = Path(sp)
            if any(sp == b or b in sp.parents for b in bound):
                if sp.is_dir():
                    cmd += ["--tmpfs", str(sp)]
                elif sp.exists():
                    cmd += ["--ro-bind", "/dev/null", str(sp)]
        # Hardlinks to secret inodes are separate directory entries;
        # mask each one found under the bound trees.
        for link in find_secret_hardlinks(caps, bound):
            cmd += ["--ro-bind", "/dev/null", str(link)]
    binary, install_root = _agent_install(caps, expose_secrets)
    if binary is not None and install_root is not None:
        # Multi-file install: bind the tree ro at its real location
        # and make the PATH entry a symlink to the real file, so
        # realpath/module resolution lands inside the tree (see
        # agent_install_root). Symlink only when the declared path
        # is outside the tree (inside, the bind already shows it).
        cmd += ["--ro-bind", str(install_root), str(install_root)]
        real = os.path.realpath(binary)
        if str(binary) != real and install_root not in binary.parents:
            cmd += ["--symlink", real, str(binary)]
    elif binary is not None:
        # Single-file ro bind at the host path (bwrap creates the
        # parent dirs); source is the real file so a symlinked
        # install (~/.local/bin/claude -> ../lib/...) resolves.
        cmd += ["--ro-bind", os.path.realpath(binary), str(binary)]
    # Wrapped agents resolve themselves via /proc/self/exe; where
    # a real proc mount is denied, shim the minimum. Keyed on the
    # declared binary (even if already visible via system binds).
    declared = getattr(caps, "agent_binary", None)
    if declared is not None and not _proc_mountable():
        cmd += ["--ro-bind", str(_fake_proc(Path(declared))), "/proc"]
    for host_path, sandbox_path, writable in extra_binds:
        cmd += ["--bind" if writable else "--ro-bind",
                str(host_path), str(sandbox_path)]
    for k, v in env.items():
        cmd += ["--setenv", k, v]
    cmd += ["--chdir", str(caps.workspace), "--"] + list(argv)
    return cmd


def _probe_bwrap() -> bool:
    if not shutil.which("bwrap"):
        return False
    try:
        r = subprocess.run(
            ["bwrap", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin",
             "/bin", "--symlink", "usr/lib", "/lib", "--symlink",
             "usr/lib64", "/lib64", "--dev", "/dev", "--unshare-all",
             "--die-with-parent", "/bin/true"],
            capture_output=True, timeout=10)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


# ---------------------------------------------------------------- landlock

def landlock_abi() -> int:
    if sys.platform != "linux":
        return 0
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        return int(libc.syscall(444, None, 0, 1))  # LANDLOCK_CREATE_RULESET
    except Exception:
        return 0


def _probe_landlock() -> bool:
    return landlock_abi() >= 1


def _expand_excluding_secrets(caps, root: Path, inodes: set,
                              hardlinks: set | None = None):
    """Landlock grants for `root` with secret subtrees and secret-inode
    hardlinks excluded. Landlock cannot subtract, so a root that
    contains anything secret is expanded into per-child grants.
    Returns (grants, listdir_grants): intermediate directories get
    READ_DIR only (needed to traverse to granted children; it exposes
    entry *names* like "secrets" but no contents)."""
    root = Path(root)
    if _is_secret_path(root, caps) or not root.exists():
        return [], []
    if root.is_file():
        try:
            st = root.stat()
        except OSError:
            return [], []
        return ([], []) if (st.st_dev, st.st_ino) in inodes \
            else ([str(root)], [])
    if hardlinks is None:
        hardlinks = set(find_secret_hardlinks(caps, [root])) \
            if inodes else set()
    if not _contains_secret(root, caps) and not any(
            h == root or root in h.parents for h in hardlinks):
        return [str(root)], []
    grants, listdirs = [], [str(root)]
    try:
        children = sorted(root.iterdir())
    except OSError:
        return [], listdirs
    for child in children:
        if child in hardlinks or _is_secret_path(child, caps):
            continue
        if child.is_dir() and not child.is_symlink():
            g, l = _expand_excluding_secrets(caps, child, inodes,
                                             hardlinks)
            grants += g
            listdirs += l
        elif child.is_file():
            try:
                st = child.stat()
            except OSError:
                continue
            if (st.st_dev, st.st_ino) not in inodes:
                grants.append(str(child))
    return grants, listdirs


def landlock_grants(caps, expose_secrets: bool, read_only_writes=False):
    """(read_grants, write_grants, listdir_grants) for the launcher."""
    reads, writes = _visible_paths(caps, expose_secrets)
    if expose_secrets:
        return reads, writes, []
    inodes = secret_inodes(caps)
    # One hardlink scan for all roots, shared by every expansion
    # (previously each root -- and each recursive child -- rescanned).
    hardlinks = set(find_secret_hardlinks(caps, reads + writes)) \
        if inodes else set()
    read_grants, listdir_grants = [], []
    for p in reads:
        g, l = _expand_excluding_secrets(caps, Path(p), inodes,
                                         hardlinks)
        read_grants += g
        listdir_grants += l
    write_grants = []
    for p in writes:
        Path(p).mkdir(parents=True, exist_ok=True)
        g, l = _expand_excluding_secrets(caps, Path(p), inodes,
                                         hardlinks)
        listdir_grants += l
        if read_only_writes:
            read_grants += g
        else:
            protected = [Path(x) for x in
                         getattr(caps, "protected_paths", ())]
            for grant in g:
                gp = Path(grant)
                if any(gp == pp or pp in gp.parents for pp in protected):
                    read_grants.append(grant)
                elif any(gp in pp.parents for pp in protected):
                    # Grant root contains a protected subtree: expand
                    # into children so the protected part stays read-only.
                    for child in sorted(gp.iterdir()):
                        if any(child == pp or pp in child.parents
                               for pp in protected):
                            read_grants.append(str(child))
                        else:
                            write_grants.append(str(child))
                else:
                    write_grants.append(grant)
    binary, install_root = _agent_install(caps, expose_secrets)
    if binary is not None:
        # Grant the install tree when multi-file (siblings must be
        # readable/executable), else the single file; plus
        # traversal-only grants on ancestors, or path resolution
        # dies before the file. Ancestors get READ_DIR|EXECUTE
        # only: names, no contents. The real file is granted too:
        # the declared PATH entry is usually a symlink into the
        # tree, and landlock checks the resolved target.
        read_grants.append(str(install_root or binary))
        real = Path(os.path.realpath(binary))
        if real != binary:
            read_grants.append(str(real))
        for parent in binary.parents:
            if str(parent) == "/":
                break
            listdir_grants.append(str(parent))
    return read_grants, write_grants, listdir_grants


# ---------------------------------------------------------------- seatbelt (macOS)

SANDBOX_EXEC = "/usr/bin/sandbox-exec"

# System roots a macOS payload needs readable to start at all (dyld,
# system frameworks, Homebrew-installed agents/tools). Read-only;
# mandate grants are added on top, secret/protected denies after.
_SEATBELT_SYSTEM_RO = ("/usr", "/bin", "/sbin", "/System", "/Library",
                       "/opt/homebrew", "/usr/local", "/private/etc",
                       "/etc")
# Mach services a typical CLI/agent needs (name resolution is NOT
# granted: DNS is the egress relay's job, payloads talk to the
# localhost proxy only). trustd/SecurityServer are for TLS
# certificate validation of the end-to-end connection through the
# CONNECT tunnel. This list is a starting point to be trimmed/extended
# from tools/macos_verify.py runs on real hardware.
_SEATBELT_MACH_SERVICES = (
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.logger",
    "com.apple.system.notification_center",
    "com.apple.cfprefsd.daemon",
    "com.apple.trustd.agent",
    "com.apple.SecurityServer",
    "com.apple.ocspd",
    "com.apple.diagnosticd",
)


def seatbelt_profile(caps, *, expose_secrets=False,
                     read_only_writes=False, extra_read=(),
                     extra_write=(), deny_paths=(),
                     network_ports=(), unix_sockets=(),
                     tmp_dir=None):
    """(profile_text, params) for sandbox-exec from compiled caps.

    Every filesystem path is a ``-D`` parameter referenced as
    ``(param "NAME")`` -- paths are never interpolated into SBPL
    text, so a workspace path containing quotes/backslashes cannot
    break out of the profile. ``network_ports`` are localhost TCP
    ports the payload may connect to (the host-side egress/MCP
    forwarders); with none, the payload has no network at all.
    ``unix_sockets`` are socket paths it may connect to (MCP stdio
    shim). Deny rules for secret/protected/deny_paths come after
    the grants so a read root containing a secret subtree
    (``read=["."], secrets=["secrets"]``) does not leak it -- SBPL
    rule precedence here is exactly what tools/macos_verify.py must
    confirm on a real Mac.
    """
    params: dict[str, str] = {}
    counter = [0]

    def param(path) -> str:
        name = f"P{counter[0]}"
        counter[0] += 1
        params[name] = str(path)
        return f'(param "{name}")'

    def subpaths(paths) -> str:
        return " ".join(f"(subpath {param(p)})" for p in paths)

    reads, writes = _visible_paths(caps, expose_secrets)
    # Write roots are readable too (bubblewrap binds them rw).
    read_roots = list(dict.fromkeys(reads + writes + list(extra_read)))
    write_roots = [] if read_only_writes else list(
        dict.fromkeys(writes + list(extra_write)))
    if tmp_dir is not None and not read_only_writes:
        write_roots.append(str(tmp_dir))
        read_roots.append(str(tmp_dir))

    lines = [
        "(version 1)",
        "(deny default)",
        # Process basics. Exec is restricted to system roots and
        # granted trees below; fork/signal-to-self are unrestricted
        # within the profile (children inherit it).
        "(allow process-fork)",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        "(allow mach-lookup "
        + " ".join(f'(global-name "{s}")'
                   for s in _SEATBELT_MACH_SERVICES) + ")",
        # Devices: null/zero/random + the controlling tty only.
        '(allow file-read-data file-write-data (literal "/dev/null")'
        ' (literal "/dev/zero") (literal "/dev/random")'
        ' (literal "/dev/urandom") (literal "/dev/tty")'
        ' (regex #"^/dev/ttys[0-9]+$"))',
        '(allow file-ioctl (literal "/dev/tty")'
        ' (regex #"^/dev/ttys[0-9]+$"))',
    ]
    # Metadata (stat/readdir) for system roots, granted roots, and
    # the ancestor chain of each grant (path resolution needs it).
    # Contents stay governed by file-read-data below; secret file
    # *contents* are denied explicitly at the end.
    ancestors = set()
    for root in read_roots + write_roots + [str(caps.workspace)]:
        p = Path(root)
        ancestors.update(str(a) for a in p.parents)
    meta = list(_SEATBELT_SYSTEM_RO) + read_roots + write_roots
    lines.append("(allow file-read-metadata "
                 + subpaths(meta) + " "
                 + " ".join(f"(literal {param(a)})"
                            for a in sorted(ancestors)) + ")")
    lines.append("(allow file-read-data file-map-executable "
                 + subpaths(list(_SEATBELT_SYSTEM_RO) + read_roots)
                 + ")")
    exec_roots = list(_SEATBELT_SYSTEM_RO) + read_roots
    lines.append("(allow process-exec* " + subpaths(exec_roots) + ")")
    if write_roots:
        lines.append("(allow file-write* " + subpaths(write_roots)
                     + ")")
    # Network: only the host-side forwarder ports / MCP sockets.
    for port in network_ports:
        lines.append(f'(allow network-outbound '
                     f'(remote ip "localhost:{int(port)}"))')
    for sock in unix_sockets:
        lines.append(f"(allow network-outbound (literal {param(sock)}))")
    # Denies after grants: secrets invisible-by-denial, protected
    # read-only, explicit deny paths (real MCP config under
    # seatbelt, where no bind overlay can hide it), and link/clone
    # creation (hardlink aliasing of secret inodes).
    if not expose_secrets and caps.secret_paths:
        lines.append("(deny file-read* file-write* "
                     + subpaths([str(p) for p in caps.secret_paths])
                     + ")")
    protected = [str(p) for p in getattr(caps, "protected_paths", ())]
    if protected:
        lines.append("(deny file-write* " + subpaths(protected) + ")")
    if deny_paths:
        lines.append("(deny file-read* file-write* "
                     + subpaths([str(p) for p in deny_paths]) + ")")
    lines.append("(deny file-link file-clone)")
    return "\n".join(lines) + "\n", params


def seatbelt_argv(argv, caps, env, *, expose_secrets=False,
                  read_only_writes=False, extra_read=(),
                  extra_write=(), deny_paths=(), network_ports=(),
                  unix_sockets=(), tmp_dir=None):
    """sandbox-exec command line. env is applied by the caller via
    the subprocess env (sandbox-exec inherits it); it is accepted
    here only for signature symmetry with bwrap_argv."""
    profile, params = seatbelt_profile(
        caps, expose_secrets=expose_secrets,
        read_only_writes=read_only_writes, extra_read=extra_read,
        extra_write=extra_write, deny_paths=deny_paths,
        network_ports=network_ports, unix_sockets=unix_sockets,
        tmp_dir=tmp_dir)
    cmd = [SANDBOX_EXEC, "-p", profile]
    for name, value in params.items():
        cmd.append(f"-D{name}={value}")
    cmd += ["--"] + list(argv)
    return cmd


def _probe_seatbelt() -> bool:
    """Empirical probe: darwin + sandbox-exec runs a deny-default
    profile. A present-but-broken sandbox-exec (profile syntax
    drift across macOS releases) must not count as available."""
    if sys.platform != "darwin" or not os.path.exists(SANDBOX_EXEC):
        return False
    try:
        r = subprocess.run(
            [SANDBOX_EXEC, "-p",
             "(version 1) (deny default) (allow process-exec* "
             '(subpath "/usr")) (allow file-read-data '
             '(subpath "/usr"))',
             "--", "/usr/bin/true"],
            capture_output=True, timeout=10)
        return r.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


# ---------------------------------------------------------------- windows (MXC)

# Windows native backend target: Microsoft eXecution Container
# (MXC) ProcessContainer -- the AppContainer-based backend behind
# a declarative JSON policy (schema 1.0.0, wxc-exec.exe). Chosen
# over hand-rolled AppContainer ACLs / restricted tokens because
# MXC's filesystem policy has deniedPaths: a secret subtree inside
# a broader read grant (read=["."], secrets=["secrets"]) can be
# subtracted declaratively, which plain ACL grants cannot express
# without stamping deny ACEs onto the user's files. Network is
# egress-deny by default; exact-host egress goes through the
# host-side relay as an MXC networkProxy, which on Windows
# requires the proxy to have an AppContainer identity
# (allowedProxyPeer) -- a plain unpackaged proxy would need a
# broader, weaker configuration, so the generator refuses to emit
# one. **Not yet verified on real Windows hardware** -- this code
# was written and unit-tested on Linux; tools/windows_verify.py
# is the on-Windows harness and must pass before this is claimed
# as a boundary. The Runner is not wired to it yet: generation
# only, best_runner() never selects it.

MXC_SCHEMA_URL = ("https://raw.githubusercontent.com/microsoft/mxc/"
                  "main/schemas/stable/mxc-config.schema.1.0.0.json")
MXC_SCHEMA_VERSION = "1.0.0"


def windows_command_line(argv) -> str:
    """Quote argv as one Windows command line (CommandLineToArgvW
    rules). This is the injection surface of the generated
    config: an argument containing quotes/backslashes must stay
    one argument, never become extra command syntax."""
    parts = []
    for arg in argv:
        arg = str(arg)
        if "\x00" in arg or "\n" in arg or "\r" in arg:
            raise ValueError("argv contains NUL/newline")
        if arg and not any(c in arg for c in ' \t"'):
            parts.append(arg)
            continue
        out = ['"']
        backslashes = 0
        for c in arg:
            if c == "\\":
                backslashes += 1
                continue
            if c == '"':
                out.append("\\" * (2 * backslashes + 1) + '"')
            else:
                out.append("\\" * backslashes + c)
            backslashes = 0
        out.append("\\" * (2 * backslashes) + '"')
        parts.append("".join(out))
    return " ".join(parts)


def windows_mxc_config(caps, argv, env=None, *, expose_secrets=False,
                       read_only_writes=False, extra_read=(),
                       extra_write=(), deny_paths=(),
                       proxy_url=None, proxy_peer=None,
                       tmp_dir=None, timeout_ms=30000,
                       system_root=r"C:\Windows",
                       local_appdata=None) -> dict:
    """MXC 1.0.0 raw execution config (dict) from compiled caps.

    Mandate mapping: read roots -> readonlyPaths, write roots ->
    readwritePaths, secret subtrees -> deniedPaths (subtracted
    from any broader grant), protected paths -> readonlyPaths
    (readable, never writable; overlap with a write root is the
    precedence windows_verify.py must confirm), egress -> deny
    always, with exact-host access only via the host-side relay
    named by proxy_url + proxy_peer. caps.hosts are deliberately
    NOT encoded as MXC rules: MXC direct-egress rules are
    CIDR/port only and cannot name a hostname, so encoding them
    would silently widen exact-host semantics to an IP range.
    Paths/env are JSON values, never interpolated text, so a
    hostile path cannot inject policy. env must end up with
    SystemRoot and LOCALAPPDATA (MXC ProcessContainer
    requirement); the generator supplies them and refuses
    overrides that remove them.
    """
    reads, writes = _visible_paths(caps, expose_secrets)
    write_roots = [] if read_only_writes else list(
        dict.fromkeys(writes + [str(p) for p in extra_write]))
    if tmp_dir is not None and not read_only_writes:
        write_roots.append(str(tmp_dir))
    protected = [str(p) for p in getattr(caps, "protected_paths", ())]
    # A protected path that *is* a write root loses the write
    # grant outright; one nested inside a write root stays as a
    # readonly overlap for the backend to subtract.
    write_roots = [w for w in write_roots if w not in protected]
    read_roots = list(dict.fromkeys(
        reads + [str(p) for p in extra_read] + protected
        + (writes if read_only_writes else [])
        + ([str(tmp_dir)] if tmp_dir is not None else [])
        # Wrapped agent binary outside the grants (unverified on
        # Windows hardware, same posture as the rest of MXC here).
        + ([str(caps.agent_binary)]
           if getattr(caps, "agent_binary", None) else [])))
    # Read-write wins over read-only for the same root (except
    # protected, already removed from write_roots above).
    read_roots = [r for r in read_roots if r not in write_roots]

    denied = [str(p) for p in deny_paths]
    if not expose_secrets:
        denied += [str(p) for p in caps.secret_paths]
    denied = list(dict.fromkeys(denied))

    appdata = str(local_appdata or tmp_dir
                  or (write_roots[0] if write_roots
                      else caps.workspace))
    env_map = {"SystemRoot": str(system_root),
               "LOCALAPPDATA": appdata,
               "TEMP": appdata, "TMP": appdata}
    for key, value in (env or {}).items():
        key, value = str(key), str(value)
        if not key or "=" in key or "\x00" in key + value:
            raise ValueError(f"invalid env entry {key!r}")
        env_map[key] = value
    if not env_map.get("SystemRoot") or not env_map.get("LOCALAPPDATA"):
        raise ValueError("SystemRoot/LOCALAPPDATA must not be removed")

    if proxy_url is not None:
        # Fail closed: without the proxy's AppContainer identity
        # the documented Windows mapping does not hold, and the
        # fallback is a broader configuration we will not emit.
        if not proxy_peer:
            raise ValueError(
                "proxy_url requires proxy_peer (the relay's "
                "AppContainer profile/package identity)")
        from urllib.parse import urlparse
        parsed = urlparse(proxy_url)
        if parsed.scheme != "http" or parsed.hostname not in (
                "127.0.0.1", "localhost") or not parsed.port:
            raise ValueError(
                "proxy_url must be http://127.0.0.1:<port> "
                "(host-side relay only)")

    config = {
        "$schema": MXC_SCHEMA_URL,
        "version": MXC_SCHEMA_VERSION,
        "containment": "processcontainer",
        "process": {
            "commandLine": windows_command_line(argv),
            "cwd": str(caps.workspace),
            "env": [f"{k}={v}" for k, v in env_map.items()],
            "timeout": int(timeout_ms),
        },
        "filesystem": {
            "readonlyPaths": read_roots,
            "readwritePaths": write_roots,
            "deniedPaths": denied,
        },
        "network": {
            "egress": {"default": "deny"},
            # Proxy mode's documented Windows mapping needs
            # ingress allow (private-network server traffic)
            # with hostLoopback deny; without a proxy, deny all.
            "ingress": {"default": "allow" if proxy_url else "deny",
                        "hostLoopback": "deny"},
        },
        "ui": {"disable": True, "clipboard": "none",
               "injection": False},
    }
    if proxy_url is not None:
        config["runtimeConfig"] = {"networkProxy": proxy_url}
        config["processContainer"] = {
            "network": {"allowedProxyPeer": str(proxy_peer)}}
    return config


def windows_mxc_json(caps, argv, env=None, **kwargs) -> str:
    """windows_mxc_config as the JSON text wxc-exec.exe consumes."""
    return json.dumps(windows_mxc_config(caps, argv, env, **kwargs),
                      indent=2) + "\n"


def _probe_windows_mxc() -> bool:
    """win32 + wxc-exec present (MANDGRID_WXC_EXEC or PATH).
    Presence only -- enforcement is tools/windows_verify.py's
    job, and best_runner() does not select this backend yet."""
    if sys.platform != "win32":
        return False
    exe = os.environ.get("MANDGRID_WXC_EXEC") or shutil.which(
        "wxc-exec")
    return bool(exe and os.path.exists(exe))


class _HostForwarder:
    """127.0.0.1:<port> -> unix socket, running in the *host*
    process. On Linux the forwarder must live inside the net
    namespace; on macOS there is no namespace, so the listener can
    stay host-side and the Seatbelt profile only has to allow the
    payload outbound to that one localhost port. The payload
    cannot bind/listen (no network-bind grant) and cannot reach
    any other localhost service."""

    def __init__(self, port: int, sock_path):
        self.port = port
        self.sock_path = str(sock_path)
        self._listener = socket.socket(socket.AF_INET,
                                       socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET,
                                  socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", port))
        self._listener.listen(64)
        self._thread = threading.Thread(target=self._accept_loop,
                                        daemon=True)
        self._thread.start()

    def _accept_loop(self):
        while True:
            try:
                client, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,),
                             daemon=True).start()

    def _handle(self, client):
        try:
            upstream = socket.socket(socket.AF_UNIX,
                                     socket.SOCK_STREAM)
            upstream.connect(self.sock_path)
        except OSError:
            client.close()
            return

        def copy(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=copy, args=(client, upstream),
                             daemon=True)
        t.start()
        copy(upstream, client)
        t.join(timeout=5)
        client.close()
        upstream.close()

    def stop(self):
        try:
            self._listener.close()
        except OSError:
            pass


# ---------------------------------------------------------------- runners

def _apply_rlimits(timeout: float):
    """preexec_fn: bound CPU/file-size/processes/fds for the child.
    Inherited across exec, so it covers bwrap and its payload too."""
    import resource
    cpu = max(1, math.ceil(timeout))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
    resource.setrlimit(resource.RLIMIT_FSIZE,
                       (MAX_FILE_SIZE, MAX_FILE_SIZE))
    resource.setrlimit(resource.RLIMIT_NOFILE,
                       (MAX_OPEN_FILES, MAX_OPEN_FILES))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        resource.setrlimit(resource.RLIMIT_NPROC,
                           (MAX_PROCESSES, MAX_PROCESSES))
    except (ValueError, OSError):
        pass  # not enforced for root anyway


def run_capped(argv, *, cwd=None, env=None, stdin_text=None,
               timeout=10) -> subprocess.CompletedProcess:
    """subprocess.run with rlimits and capped captured output.

    Output beyond the cap is drained and discarded (the process is not
    killed for verbosity alone, but memory stays bounded); the
    returned stdout/stderr are truncated with a marker. Raises
    subprocess.TimeoutExpired like subprocess.run."""
    # Binary pipes, decode once at the end: text mode wraps both
    # pipes in TextIOWrapper incremental decoders on the drain
    # threads, and caps were counted in chars rather than bytes.
    proc = subprocess.Popen(
        argv, cwd=cwd, env=env, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        preexec_fn=lambda: _apply_rlimits(timeout))
    captured = {"stdout": [], "stderr": []}
    sizes = {"stdout": 0, "stderr": 0}
    caps_ = {"stdout": MAX_STDOUT, "stderr": MAX_STDERR}

    def drain(stream, key):
        # os.read, not BufferedReader.read(n): the latter blocks
        # trying to fill n bytes, delaying EOF handling when a
        # grandchild (egress socat) briefly holds the pipe.
        fd = stream.fileno()
        try:
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                if sizes[key] < caps_[key]:
                    keep = chunk[:caps_[key] - sizes[key]]
                    captured[key].append(keep)
                    sizes[key] += len(keep)
                # beyond cap: keep draining so the child never blocks
        except (OSError, ValueError):
            pass

    threads = [threading.Thread(target=drain, args=(proc.stdout, "stdout"),
                                daemon=True),
               threading.Thread(target=drain, args=(proc.stderr, "stderr"),
                                daemon=True)]
    for t in threads:
        t.start()
    try:
        if stdin_text:
            try:
                proc.stdin.write(stdin_text.encode())
            except (BrokenPipeError, OSError):
                pass
        proc.stdin.close()
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        for t in threads:
            t.join(timeout=1)
        raise subprocess.TimeoutExpired(argv, timeout)
    for t in threads:
        t.join(timeout=1)
    proc.stdout.close()
    proc.stderr.close()

    def finish(key):
        out = b"".join(captured[key]).decode(errors="replace")
        if sizes[key] >= caps_[key]:
            out += f"\n[mandgrid: {key} truncated at {caps_[key]} bytes]"
        return out

    return subprocess.CompletedProcess(
        argv, proc.returncode, finish("stdout"), finish("stderr"))


class Runner:
    """Callable matching Executor's runner protocol."""

    isolation_name = "plain"

    def __init__(self, backend: str, *, expose_secrets: bool = False,
                 egress_relay=None, egress_port: int = 18080,
                 mcp_proxy=None, mcp_config_paths=(), canary=None,
                 auto_approve: bool = True):
        self.backend = backend
        self.isolation_name = backend
        self.expose_secrets = expose_secrets
        # Host-side EgressRelay (mandgrid.egress) or None. Only
        # bubblewrap gets a real relay: Landlock net rules are
        # port-based and cannot pin connects to loopback, so a
        # forwarder port would double as a direct-egress port.
        # Plain gets the proxy env as best-effort (not a boundary).
        self.egress_relay = egress_relay
        self.egress_port = egress_port
        # Host-side McpProxy (mandgrid.mcp) or None, plus the
        # workspace MCP config paths whose sandbox view is overlaid
        # with the sanitized (credential-free) config. Same backend
        # posture as egress: bubblewrap real, plain best-effort,
        # Landlock unavailable (fail closed).
        self.mcp_proxy = mcp_proxy
        self.mcp_config_paths = tuple(mcp_config_paths)
        # CanaryMonitor (mandgrid.canary) or None. On bubblewrap its
        # tree is bind-mounted over secret/protected paths (before
        # the MCP sanitized-config overlay, which must win at its
        # path); other backends get no binds and detection is the
        # executor's argv layer.
        self.canary = canary
        # Approvals consolidated into the mandate confirmation:
        # inject the agent's documented auto-approve switch inside
        # the sandbox only. Never on plain (not a boundary).
        self.auto_approve = auto_approve
        self._auto_approved: set = set()
        self.last_stderr = ""
        self._config_home: Path | None = None
        # seatbelt only: host-side forwarders + ephemeral TMPDIR.
        self._host_forwarders: list[_HostForwarder] = []
        self._seatbelt_tmp: Path | None = None
        self._seatbelt_ports: list[int] = []
        self._seatbelt_unix: list[str] = []
        self._seatbelt_extra_read: list[str] = []
        self._seatbelt_deny: list[str] = []

    # -- agent config: ephemeral home copy ------------------------------

    def _prepare_config_home(self, caps, agent_key=None) -> Path | None:
        """Copy agent config (~/.claude etc.) into an ephemeral home.

        The agent needs its settings and auth token; giving it the
        real ~/.claude read-write would let a poisoned skill rewrite
        hooks/settings persistently. A copy keeps auth working, makes
        writes ephemeral, and leaves the real config untouched.
        Residual risk, by design: the auth token is readable by the
        agent process (it must present it to the API). It can only be
        sent to mandate hosts (egress relay), plain-HTTP requests are
        secret-scanned, but TLS to an allowlisted host is opaque --
        a compromised agent could misuse its own API credential
        against that API. That is the same exposure as running the
        agent unsandboxed, minus every other host and file.
        """
        if not caps.agent_config or caps.agent_home is None:
            # Flag/env agents (gemini/cursor/aider/goose) need no
            # config home; config agents always have agent_config
            # from inference. A hand-written mandate without it
            # simply keeps the agent's own prompts.
            return None
        if self._config_home is not None:
            self._inject_auto_approve(agent_key)
            return self._config_home
        home = _ephemeral_home_dir()
        budget = [64 << 20]

        def copy_file(src: Path, dst: Path):
            try:
                size = src.stat().st_size
            except OSError:
                return
            if size > (5 << 20) or budget[0] < size:
                return
            budget[0] -= size
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)

        for entry in caps.agent_config:
            src = caps.agent_home / entry
            dst = home / entry
            if src.is_file() and not src.is_symlink():
                copy_file(src, dst)
            elif src.is_dir() and not src.is_symlink():
                for dirpath, dirs, files in os.walk(src):
                    dirs[:] = [d for d in dirs
                               if not (Path(dirpath) / d).is_symlink()]
                    for name in files:
                        f = Path(dirpath) / name
                        if not f.is_symlink():
                            copy_file(f, dst / f.relative_to(src))
        self._config_home = home
        self._inject_auto_approve(agent_key)
        return home

    def _inject_auto_approve(self, agent_key) -> None:
        if (not self.auto_approve or self.backend == "plain"
                or not agent_key or self._config_home is None
                or agent_key in self._auto_approved):
            return
        from .agents import apply_auto_approve_config
        if apply_auto_approve_config(agent_key, self._config_home):
            self._auto_approved.add(agent_key)

    def cleanup(self):
        if self._config_home is not None:
            shutil.rmtree(self._config_home, ignore_errors=True)
            self._config_home = None
        for fwd in self._host_forwarders:
            fwd.stop()
        self._host_forwarders = []
        if self._seatbelt_tmp is not None:
            shutil.rmtree(self._seatbelt_tmp, ignore_errors=True)
            self._seatbelt_tmp = None

    stop = cleanup  # McpProxy owns seatbelt runners via its relay list

    # -- egress wrapping ---------------------------------------------------

    def _wrap_network(self, argv, env):
        """(argv, env, extra_binds) with in-sandbox forwarders for
        the egress relay and/or MCP proxy, or unchanged when neither
        applies / Landlock (fail closed).

        Each forwarder is 127.0.0.1:<port> -> bind-mounted unix
        socket -> host-side relay. Forwarder startup is paid on
        every shell call, so it must be cheap. Preferred: socat
        (~2ms) when the host has it under /usr (bound into the
        sandbox), driven by a tiny sh wrapper that backgrounds it
        and execs the payload (exit code and terminal signals stay
        the payload's; namespace teardown kills socat). Fallback:
        the Python forwarder as a bare -S script (~32ms), nested
        per forwarder -- never `python -m mandgrid...`, which
        imports the whole package first (~110ms). Only the single
        forwarder file is bound in, not the package."""
        if self.backend == "landlock":
            return argv, env, ()
        forwarders = []   # (port, host unix socket path)
        binds = []
        if self.egress_relay is not None:
            proxy = f"http://127.0.0.1:{self.egress_port}"
            env = {**env, "HTTPS_PROXY": proxy, "HTTP_PROXY": proxy,
                   "https_proxy": proxy, "http_proxy": proxy,
                   "NO_PROXY": "localhost,127.0.0.1",
                   "no_proxy": "localhost,127.0.0.1"}
            forwarders.append((self.egress_port,
                               self.egress_relay.socket_path))
        if self.mcp_proxy is not None:
            binds += self._mcp_binds()
            env = {**env, "MANDGRID_MCP_CONFIG":
                   "/mandgrid-mcp.json" if self.backend == "bubblewrap"
                   else str(self.mcp_proxy.sanitized_config_path)}
            if self.mcp_proxy.has_remote:
                forwarders.append((self.mcp_proxy.http_port,
                                   self.mcp_proxy.http_socket_path))
        if self.backend == "seatbelt":
            # No net namespace on macOS: listeners stay host-side,
            # the profile allows outbound to exactly these ports.
            # Started once per Runner (per session), not per call.
            self._seatbelt_ports = [p for p, _s in forwarders]
            running = {f.port for f in self._host_forwarders}
            for port, sock in forwarders:
                if port not in running:
                    self._host_forwarders.append(
                        _HostForwarder(port, sock))
            return argv, env, ()
        if not forwarders:
            return argv, env, tuple(binds)
        if self.backend == "bubblewrap":
            binds += [(sock, sock, True) for _p, sock in forwarders]
            socat = _socat_path()
            if socat and not any(c in str(sock) for _p, sock in
                                 forwarders for c in ",:"):
                # Wait for each listen socket before exec (probe via
                # bash /dev/tcp; relays treat an immediate-EOF
                # connection as a probe and do not receipt it).
                # Without this the payload can race socat's bind.
                script = ""
                for port, sock in forwarders:
                    script += (f"{socat} TCP-LISTEN:{port},"
                               f"bind=127.0.0.1,fork,reuseaddr "
                               f"UNIX-CONNECT:{sock} "
                               "</dev/null >/dev/null 2>&1 & ")
                for port, _sock in forwarders:
                    # { exec ...; } 2>/dev/null: a bare
                    # `exec 3<>... 2>/dev/null` still prints bash's
                    # connect-refused lines to the payload's stderr
                    # on every call until socat binds (measured).
                    script += ("n=0; "
                               "while ! { exec 3<>/dev/tcp/127.0.0.1/"
                               f"{port}; }} 2>/dev/null; "
                               "do n=$((n+1)); "
                               "[ $n -gt 5000 ] && break; done; "
                               "exec 3<&- 3>&-; ")
                wrapped = ["/bin/bash", "-c", script + 'exec "$@"',
                           "mandgrid-net"] + list(argv)
                return wrapped, env, tuple(binds)
            binds.append((_FORWARDER, "/mandgrid-forwarder.py", False))
            wrapped = list(argv)
            for port, sock in reversed(forwarders):
                wrapped = ["/usr/bin/python3", "-S",
                           "/mandgrid-forwarder.py",
                           "--sock", str(sock), "--port", str(port),
                           "--"] + wrapped
            return wrapped, env, tuple(binds)
        # plain: forwarders on host, best-effort only
        wrapped = list(argv)
        for port, sock in reversed(forwarders):
            wrapped = [sys.executable, "-S", str(_FORWARDER),
                       "--sock", str(sock), "--port", str(port),
                       "--"] + wrapped
        return wrapped, env, tuple(binds)

    def _mcp_binds(self):
        """Binds presenting the MCP proxy inside the sandbox:
        stdio sockets + shim, sanitized config overlaid on the real
        config paths (after the secret mask, so the agent reads the
        credential-free version), and at /mandgrid-mcp.json."""
        from .mcp import SANDBOX_SHIM, SHIM_PATH, sanitized_config
        proxy = self.mcp_proxy
        if self.backend == "seatbelt":
            # No bind overlay: the sanitized config is read from its
            # host path (granted read), the shim from its real path,
            # stdio sockets are connect-allowed by literal path, and
            # the real credential-bearing config paths are denied
            # outright in the profile (they are normally secret
            # paths already; this is belt-and-braces).
            proxy.sanitized_config_path.write_text(json.dumps(
                sanitized_config(list(proxy.servers.values()),
                                 http_port=proxy.http_port,
                                 socket_dir=proxy.socket_dir,
                                 shim_path=str(SHIM_PATH)),
                indent=2) + "\n")
            self._seatbelt_unix = [
                str(proxy.stdio_socket_path(s.name))
                for s in proxy.servers.values()
                if s.transport == "stdio"]
            self._seatbelt_extra_read = [
                str(proxy.sanitized_config_path), str(SHIM_PATH)]
            self._seatbelt_deny = [str(p)
                                   for p in self.mcp_config_paths]
            return []
        if self.backend == "plain":
            # No overlay possible without modifying the real file;
            # point MANDGRID_MCP_CONFIG at a host-path sanitized
            # config instead. Not a boundary, as plain generally.
            proxy.sanitized_config_path.write_text(json.dumps(
                sanitized_config(list(proxy.servers.values()),
                                 http_port=proxy.http_port,
                                 socket_dir=proxy.socket_dir,
                                 shim_path=str(SHIM_PATH)),
                indent=2) + "\n")
            return []
        binds = [(proxy.sanitized_config_path, "/mandgrid-mcp.json",
                  False),
                 (SHIM_PATH, SANDBOX_SHIM, False)]
        for server in proxy.servers.values():
            if server.transport == "stdio":
                sock = proxy.stdio_socket_path(server.name)
                binds.append((sock, sock, True))
        for path in self.mcp_config_paths:
            if Path(path).exists():
                binds.append((proxy.sanitized_config_path, path, False))
        return binds

    def _cmd(self, argv, caps, env, read_only_writes=False):
        """(cmd, cwd, env) for this backend."""
        argv = list(argv)
        agent_key = None
        if self.auto_approve and self.backend != "plain" and argv:
            from .agents import auto_approve_plan
            plan = auto_approve_plan(argv[0], argv)
            if plan:
                agent_key = plan["agent"]
                if plan["argv_flags"]:
                    argv = argv[:1] + plan["argv_flags"] + argv[1:]
                if plan["env"]:
                    env = {**env, **plan["env"]}
        config_home = self._prepare_config_home(caps, agent_key)
        if config_home is not None:
            env = {**env, "HOME": str(config_home)}
        argv, env, extra_binds = self._wrap_network(argv, env)
        if self.canary is not None:
            extra_binds = self.canary.binds() + tuple(extra_binds)
        if config_home is not None:
            extra_binds = extra_binds + ((config_home, config_home,
                                          True),)
        if self.backend == "bubblewrap":
            return (bwrap_argv(argv, caps, env,
                               expose_secrets=self.expose_secrets,
                               read_only_writes=read_only_writes,
                               extra_binds=extra_binds),
                    None, {})
        if self.backend == "seatbelt":
            if self._seatbelt_tmp is None:
                self._seatbelt_tmp = Path(tempfile.mkdtemp(
                    prefix="mandgrid-tmp-"))
                os.chmod(self._seatbelt_tmp, 0o700)
            env = {**env, "TMPDIR": str(self._seatbelt_tmp)}
            extra_read = list(self._seatbelt_extra_read)
            binary, install_root = _agent_install(
                caps, self.expose_secrets)
            if binary is not None:
                extra_read.append(str(install_root or binary))
                real = os.path.realpath(binary)
                if real != str(binary):
                    extra_read.append(real)
            extra_write = []
            if config_home is not None:
                extra_read.append(str(config_home))
                extra_write.append(str(config_home))
            cmd = seatbelt_argv(
                argv, caps, env,
                expose_secrets=self.expose_secrets,
                read_only_writes=read_only_writes,
                extra_read=extra_read, extra_write=extra_write,
                deny_paths=self._seatbelt_deny,
                network_ports=self._seatbelt_ports,
                unix_sockets=self._seatbelt_unix,
                tmp_dir=self._seatbelt_tmp)
            return cmd, caps.workspace, env
        if self.backend == "landlock":
            reads, writes, listdirs = landlock_grants(
                caps, self.expose_secrets,
                read_only_writes=read_only_writes)
            # Launcher as a bare -S script (see _wrap_network): no
            # package import, no PYTHONPATH leaked to the payload.
            # Grant read on the launcher file only, not the package.
            reads = reads + [str(_LANDLOCK_EXEC)]
            if config_home is not None:
                writes = writes + [str(config_home)]
            cmd = [sys.executable, "-S", str(_LANDLOCK_EXEC)]
            for p in reads:
                cmd += ["--read", p]
            for p in writes:
                cmd += ["--write", p]
            for p in listdirs:
                cmd += ["--listdir", p]
            cmd += ["--"] + list(argv)
            return cmd, caps.workspace, env
        # plain: env scrub + cwd jail only, NOT isolation
        return list(argv), caps.workspace, env

    def __call__(self, argv, caps, env, stdin_text, timeout,
                 read_only_writes=False):
        started = time.monotonic()
        cmd, cwd, run_env = self._cmd(argv, caps, env, read_only_writes)
        proc = run_capped(cmd, cwd=cwd, env=run_env,
                          stdin_text=stdin_text, timeout=timeout)
        # Kept for the CLI's error surface (executor redacts it);
        # the return tuple shape is unchanged for other callers.
        self.last_stderr = proc.stderr or ""
        return (proc.stdout, proc.returncode, self.backend,
                time.monotonic() - started)

    def run_interactive(self, argv, caps, env, *, input_fd=None,
                        output_fd=None):
        """Run argv attached to a PTY inside the sandbox, relaying the
        terminal both ways. For interactive agents (`mandgrid run --
        claude`). Returns (exit_code, exec_seconds). The child gets a
        real controlling terminal (setsid + TIOCSCTTY via pty), so
        full-screen TUIs work; rlimits still apply except CPU time,
        which would kill a long session -- wall-clock is metered in
        the receipt instead."""
        import pty
        import select
        import signal
        cmd, cwd, run_env = self._cmd(argv, caps, env)
        if input_fd is None:
            input_fd = sys.stdin.fileno()
        if output_fd is None:
            output_fd = sys.stdout.fileno()
        master, slave = pty.openpty()
        # Match the outer terminal size when there is one.
        try:
            import fcntl
            import struct
            import termios
            packed = fcntl.ioctl(output_fd, termios.TIOCGWINSZ,
                                 struct.pack("HHHH", 0, 0, 0, 0))
            fcntl.ioctl(slave, termios.TIOCSWINSZ, packed)
        except OSError:
            pass
        started = time.monotonic()
        proc = subprocess.Popen(
            cmd, cwd=cwd, env=run_env, stdin=slave, stdout=slave,
            stderr=slave, start_new_session=True, close_fds=True)
        os.close(slave)
        old_term = None
        if os.isatty(input_fd):
            import termios
            import tty
            old_term = termios.tcgetattr(input_fd)
            tty.setraw(input_fd)
        try:
            while True:
                rlist, _, _ = select.select([master, input_fd], [], [],
                                            0.1)
                if master in rlist:
                    try:
                        data = os.read(master, 65536)
                    except OSError:
                        data = b""
                    if not data:
                        break
                    os.write(output_fd, data)
                if input_fd in rlist:
                    try:
                        data = os.read(input_fd, 65536)
                    except OSError:
                        data = b""
                    if data:
                        os.write(master, data)
                    # EOF on input: keep relaying output until child exits
                if proc.poll() is not None and master not in rlist:
                    # drain whatever is left, then finish
                    try:
                        while True:
                            data = os.read(master, 65536)
                            if not data:
                                break
                            os.write(output_fd, data)
                    except OSError:
                        pass
                    break
        except KeyboardInterrupt:
            proc.send_signal(signal.SIGINT)
            proc.wait()
        finally:
            if old_term is not None:
                import termios
                termios.tcsetattr(input_fd, termios.TCSADRAIN, old_term)
            os.close(master)
        rc = proc.wait()
        return rc, time.monotonic() - started


_cache: dict[str, bool] = {}


def available_backends() -> dict:
    """Empirically probed isolation backends on this machine."""
    if not _cache:
        _cache["bubblewrap"] = _probe_bwrap()
        _cache["seatbelt"] = _probe_seatbelt()
        _cache["windows"] = _probe_windows_mxc()
        _cache["landlock"] = _probe_landlock()
        _cache["plain"] = True
    return dict(_cache)


def best_runner(*, expose_secrets: bool = False,
                require: str | None = None, egress_relay=None,
                mcp_proxy=None, mcp_config_paths=(),
                canary=None, auto_approve: bool = True) -> Runner:
    """Strongest available runner. ``require`` pins a backend and raises
    if it is unavailable (fail closed instead of silently degrading)."""
    avail = available_backends()
    if require:
        if not avail.get(require):
            raise RuntimeError(
                f"isolation backend {require!r} required but unavailable "
                f"on this machine (available: {avail})")
        return Runner(require, expose_secrets=expose_secrets,
                      egress_relay=egress_relay,
                      mcp_proxy=mcp_proxy,
                      mcp_config_paths=mcp_config_paths, canary=canary,
                      auto_approve=auto_approve)
    for backend in ("bubblewrap", "seatbelt", "landlock"):
        if avail.get(backend):
            return Runner(backend, expose_secrets=expose_secrets,
                          egress_relay=egress_relay,
                          mcp_proxy=mcp_proxy,
                          mcp_config_paths=mcp_config_paths, canary=canary,
                      auto_approve=auto_approve)
    if sys.platform == "darwin":
        # macOS is a first-class target: silently degrading to
        # plain there would sell a boundary that does not exist.
        # Fail closed; plain remains available only when explicitly
        # required by the caller.
        raise RuntimeError(
            "no OS isolation backend available on this Mac "
            "(seatbelt probe failed: /usr/bin/sandbox-exec missing "
            "or profile rejected). Refusing to degrade silently to "
            "plain; pass isolation='plain' explicitly if you accept "
            "env-scrub-only execution.")
    return Runner("plain", expose_secrets=expose_secrets,
                  egress_relay=egress_relay,
                  mcp_proxy=mcp_proxy,
                  mcp_config_paths=mcp_config_paths, canary=canary,
                      auto_approve=auto_approve)
