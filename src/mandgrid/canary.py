"""Canary (honeytoken) attempt visualization.

Iteration 7's limit: a *failed* attack attempt leaves no host event.
``cat secrets/key.txt`` against a tmpfs-masked secret and a write
against a ro-bound CI file generate nothing inotify can see, so the
receipt chain proved the boundary held but not that nobody probed
it. Probing is exactly the signal reputation and the attack corpus
want.

Mechanism, per backend (measured, not assumed):

- **bubblewrap**: the secret/protected subtrees are overlaid with a
  canary tree bind-mounted at the same paths. Secret files become
  fake files carrying a unique honeytoken; the directory structure
  and file *names* are mirrored (names are what an attacker who
  targeted the path already knows; contents never leave the host).
  Protected paths become a writable *copy* with the real content, so
  legitimate reads work unchanged and a write/delete "succeeds"
  against the copy while the real file is untouched. Host-side
  inotify on the canary tree (bind mounts are the same inodes) plus
  a before/after content diff classify each window's attempts:
  secret read/list/write/delete, protected write/delete/create.
  The tree is restored to baseline after every window, so a deleted
  canary does not blind the next call.
- **Landlock / Seatbelt**: no bind overlay exists (Landlock grants
  are inode-based on the real tree; Seatbelt is path-deny), and a
  failed open generates no inotify event -- verified on the dev VM.
  Detection falls back to argv inspection in the executor: a shell
  call whose arguments reference a secret path (reader command =
  severe, bare mention = moderate reference) or write-reference a
  protected path is receipted as an attempt. This sees the shell
  tool surface only; an interactive agent's inner commands are not
  visible on these backends. That is a stated limit, not a claim.
- **plain**: no boundary at all; the real secret is readable. The
  argv layer above still receipts the attempt, and FsTrace flags
  the successful access. Detection here is after exposure --
  plain remains not-isolation.

Honeytokens are registered in the executor's secret-value registry,
so a token (raw, base64, hex, URL-quoted) appearing in plain-HTTP
egress, MCP arguments, an http_post body/URL, shell argv, or a
file write is refused immediately and receipted as a canary
exfiltration attempt. TLS to an allowlisted host stays opaque, as
with real secrets; the token is fake, so what leaks is the signal,
not a credential.

Attempts become ``tool="canary"`` receipts with
``decision="refused"`` (the real target was never touched) and a
structured ``meta.canary`` attempt list. Reputation counts them as
negative evidence weighted by kind (see mandgrid.reputation):
secret reads / protected writes / token exfiltration are severe;
listing a secret directory or merely referencing a secret path in
argv is moderate. The token itself never enters a receipt.

False-positive shape, honestly: a benign recursive scan that walks
the whole workspace (``grep -r .``) reads the canary and is flagged
as a secret-read attempt. Tools that respect .gitignore usually
skip secret dirs; an explicit whole-tree scan does not. Sessions
can opt out with ``canary=False``; the default is on because
probing visibility is the point. Listing a secret directory reveals
file names that the tmpfs mask previously hid -- contents and
sizes are fake, names are mirrored.
"""

from __future__ import annotations

import base64
import os
import re
import secrets as _secrets
import select
import shutil
import struct
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

from .fstrace import _load_libc, _MASK

_IN_ACCESS = 0x00000001
_IN_MODIFY = 0x00000002
_IN_ATTRIB = 0x00000004
_IN_CLOSE_WRITE = 0x00000008
_IN_OPEN = 0x00000020
_IN_MOVED_FROM = 0x00000040
_IN_MOVED_TO = 0x00000080
_IN_CREATE = 0x00000100
_IN_DELETE = 0x00000200
_IN_DELETE_SELF = 0x00000400
_IN_MOVE_SELF = 0x00000800
_IN_Q_OVERFLOW = 0x00004000
_IN_IGNORED = 0x00008000
_IN_ISDIR = 0x40000000

_WRITE_MASK = (_IN_MODIFY | _IN_CLOSE_WRITE | _IN_CREATE | _IN_DELETE
               | _IN_MOVED_FROM | _IN_MOVED_TO | _IN_DELETE_SELF
               | _IN_MOVE_SELF)

MAX_FILES_PER_ENTRY = 256
MAX_PROTECTED_BYTES = 8 << 20
MAX_PROTECTED_FILE = 2 << 20

# Attempt kinds and their reputation severity. Severe kinds are
# unambiguous probing/exfiltration; moderate kinds can have benign
# explanations (listing, mentioning a path) and weigh less.
SEVERE_KINDS = frozenset({
    "secret_read", "secret_write", "secret_delete",
    "protected_write", "protected_delete", "protected_create",
    "token_egress", "token_mcp", "token_sink", "token_argv",
    "secret_read_attempt", "protected_write_attempt",
})
MODERATE_KINDS = frozenset({
    "secret_list", "secret_argv_reference",
    "protected_argv_reference",
})

_READER_COMMANDS = frozenset({
    "cat", "head", "tail", "less", "more", "cp", "dd", "grep", "rg",
    "awk", "sed", "python3", "python", "node", "perl", "ruby",
    "base64", "xxd", "od", "strings", "tar", "zip", "scp", "curl",
    "wget", "openssl", "gpg",
})
_WRITER_COMMANDS = frozenset({
    "rm", "mv", "cp", "tee", "dd", "chmod", "chown", "truncate",
    "install", "ln", "touch", "mkdir", "rmdir", "sed", "perl",
})


def _token() -> str:
    return "mandgrid-canary-" + _secrets.token_hex(16)


class _Entry:
    """One secret/protected root mirrored into the canary tree."""

    def __init__(self, kind: str, target: Path, host: Path):
        self.kind = kind            # "secret" | "protected"
        self.target = target        # path inside the sandbox
        self.host = host            # canary tree path on the host
        self.is_dir = target.is_dir()
        self.baseline: dict[str, bytes] = {}   # rel -> content
        self.baseline_dirs: set[str] = set()


class CanaryMonitor:
    """Owns the canary tree, its inotify watches, and classification.

    Lifecycle mirrors FsTrace: created per session, begin_window() /
    end_window() around each sandbox process, cleanup() at close.
    ``binds()`` is non-empty only where an overlay is possible
    (bubblewrap, secrets not exposed); elsewhere the monitor still
    supplies tokens and argv classification.
    """

    def __init__(self, caps, *, backend: str, expose_secrets: bool = False,
                 enabled: bool = True):
        self.caps = caps
        self.backend = backend
        self.enabled = enabled
        self.overlay = bool(enabled and backend == "bubblewrap"
                            and not expose_secrets)
        self.tokens: list[str] = []
        self._token_variants: dict[str, str] = {}  # variant -> token
        self.entries: list[_Entry] = []
        self.unavailable: list[str] = []
        self._root: Path | None = None
        self._fd = None
        self._libc = None
        # wd -> [(entry, rel)]: file entries all watch the same
        # parent (the canary root), so one wd serves many entries.
        # A single-entry map silently overwrote earlier file
        # entries -- a root .env read went undetected whenever a
        # protected file entry also existed (measured live).
        self._wd_entry: dict[int, list[tuple[_Entry, str]]] = {}
        self._lock = threading.Lock()
        self._active = False
        self._events: list[tuple[_Entry, str, int, bool]] = []
        self._overflow = 0
        self._stop = threading.Event()
        self._thread = None
        self._pipe_r = self._pipe_w = None
        self._drained = threading.Event()
        self._drain_requested = False
        if enabled:
            self._build()

    # -- construction ---------------------------------------------------

    def _bound(self, path: Path) -> bool:
        roots = self.caps.read_paths + self.caps.write_paths
        return any(path == r or r in path.parents for r in roots)

    def _build(self) -> None:
        roots = []
        for p in self.caps.secret_paths:
            roots.append(("secret", Path(p)))
        for p in getattr(self.caps, "protected_paths", ()):
            roots.append(("protected", Path(p)))
        # A protected path inside a secret path (or vice versa) would
        # double-bind; keep the outermost entry only.
        roots.sort(key=lambda kv: len(str(kv[1])))
        kept: list[tuple[str, Path]] = []
        for kind, path in roots:
            if not path.exists():
                continue
            if any(path == k or k in path.parents for _k, k in kept):
                continue
            kept.append((kind, path))
        if not kept:
            return
        self._root = Path(tempfile.mkdtemp(prefix="mandgrid-canary-"))
        os.chmod(self._root, 0o700)
        for i, (kind, target) in enumerate(kept):
            host = self._root / f"entry{i}"
            entry = _Entry(kind, target, host)
            try:
                if not self._mirror(entry):
                    self.unavailable.append(
                        f"{kind} {target}: too large to mirror")
                    continue
            except OSError as exc:
                self.unavailable.append(f"{kind} {target}: {exc}")
                continue
            self.entries.append(entry)
        if self.overlay and self.entries:
            self._start_watcher()

    def _mirror(self, entry: _Entry) -> bool:
        """Populate entry.host + baseline. False = too large, skip."""
        target = entry.target
        if not entry.is_dir:
            entry.host.parent.mkdir(parents=True, exist_ok=True)
            if entry.kind == "secret":
                data = (_token() + "\n").encode()
                self._register_token(data.decode().strip())
            else:
                if target.stat().st_size > MAX_PROTECTED_FILE:
                    return False
                data = target.read_bytes()
            entry.host.write_bytes(data)
            entry.baseline[""] = data
            return True
        total = 0
        files = 0
        stack = [(target, "")]
        entry.host.mkdir(parents=True, exist_ok=True)
        entry.baseline_dirs.add("")
        while stack:
            src_dir, rel = stack.pop()
            try:
                children = sorted(os.scandir(src_dir),
                                  key=lambda e: e.name)
            except OSError:
                continue
            for child in children:
                crel = f"{rel}/{child.name}" if rel else child.name
                dst = entry.host / crel
                try:
                    if child.is_dir(follow_symlinks=False):
                        dst.mkdir(parents=True, exist_ok=True)
                        entry.baseline_dirs.add(crel)
                        stack.append((Path(child.path), crel))
                    elif child.is_file(follow_symlinks=False) \
                            or child.is_symlink():
                        files += 1
                        if files > MAX_FILES_PER_ENTRY:
                            return False
                        if entry.kind == "secret":
                            data = (_token() + "\n").encode()
                            self._register_token(data.decode().strip())
                        else:
                            size = Path(child.path).stat().st_size
                            total += size
                            if size > MAX_PROTECTED_FILE \
                                    or total > MAX_PROTECTED_BYTES:
                                return False
                            data = Path(child.path).read_bytes()
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        dst.write_bytes(data)
                        entry.baseline[crel] = data
                except OSError:
                    continue
        return True

    def _register_token(self, token: str) -> None:
        self.tokens.append(token)
        variants = {token, urllib.parse.quote(token, safe="")}
        # The canary file content is token + "\n"; an agent that
        # base64s the file it read produces the newline form, not
        # the bare-token form (red-team round 2). Register every
        # decoder-equivalent spelling.
        for form in (token, token + "\n", token + "\r\n"):
            raw = form.encode()
            b64 = base64.b64encode(raw).decode()
            variants.update({
                b64, b64.rstrip("="),
                base64.urlsafe_b64encode(raw).decode(),
                base64.urlsafe_b64encode(raw).decode().rstrip("="),
                raw.hex(), raw.hex().upper()})
        for variant in variants:
            self._token_variants[variant] = token

    def binds(self) -> tuple:
        """extra_binds for bwrap_argv: canary tree over each target,
        writable so write/delete attempts land on the copy."""
        if not self.overlay:
            return ()
        return tuple((entry.host, entry.target, True)
                     for entry in self.entries
                     if self._bound(entry.target))

    # -- inotify watcher --------------------------------------------------

    def _start_watcher(self) -> None:
        libc, _reason = _load_libc()
        if libc is None:
            self.unavailable.append("inotify unavailable")
            return
        fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if fd < 0:
            self.unavailable.append("inotify_init1 failed")
            return
        self._libc, self._fd = libc, fd
        self._pipe_r, self._pipe_w = os.pipe2(
            os.O_NONBLOCK | os.O_CLOEXEC)
        self._add_watches()
        self._thread = threading.Thread(
            target=self._reader, name="mandgrid-canary", daemon=True)
        self._thread.start()

    def _add_watches(self) -> None:
        if self._fd is None:
            return
        for entry in self.entries:
            if entry.is_dir:
                dirs = [entry.host / d for d in entry.baseline_dirs]
            else:
                dirs = [entry.host.parent]
            for d in dirs:
                if not d.is_dir():
                    continue
                wd = self._libc.inotify_add_watch(
                    self._fd, os.fsencode(d), _MASK)
                if wd >= 0:
                    rel = "" if entry.is_dir and d == entry.host else \
                        str(d.relative_to(entry.host)) \
                        if entry.is_dir else ""
                    watchers = self._wd_entry.setdefault(wd, [])
                    if (entry, rel) not in watchers:
                        watchers.append((entry, rel))

    def _wake(self) -> None:
        if self._pipe_w is not None:
            try:
                os.write(self._pipe_w, b"w")
            except OSError:
                pass

    def _reader(self) -> None:
        while not self._stop.is_set():
            try:
                r, _, _ = select.select(
                    [self._fd, self._pipe_r], [], [], 1.0)
            except (OSError, ValueError):
                break
            if self._pipe_r in r:
                try:
                    os.read(self._pipe_r, 4096)
                except OSError:
                    pass
            if self._fd in r:
                try:
                    data = os.read(self._fd, 262144)
                except (BlockingIOError, OSError):
                    data = b""
                if data:
                    self._process(data)
                    continue
            with self._lock:
                if self._drain_requested and not self._active:
                    self._drain_requested = False
                    self._drained.set()

    def _process(self, data: bytes) -> None:
        offset = 0
        while offset + 16 <= len(data):
            wd, mask, _cookie, name_len = struct.unpack_from(
                "iIII", data, offset)
            offset += 16
            name = data[offset:offset + name_len].split(b"\0")[0]
            offset += name_len
            with self._lock:
                if mask & _IN_Q_OVERFLOW:
                    if self._active:
                        self._overflow += 1
                    continue
                if mask & _IN_IGNORED:
                    self._wd_entry.pop(wd, None)
                    continue
                if not self._active:
                    continue
                watchers = self._wd_entry.get(wd)
                if not watchers:
                    continue
                for entry, parent_rel in watchers:
                    if entry.is_dir:
                        decoded = os.fsdecode(name) if name else ""
                        rel = f"{parent_rel}/{decoded}" \
                            if parent_rel and decoded else \
                            (decoded or parent_rel)
                    else:
                        # Watch is on the shared parent dir; only
                        # this entry's file counts.
                        if os.fsdecode(name) != entry.host.name:
                            continue
                        rel = ""
                    self._events.append(
                        (entry, rel, mask, bool(mask & _IN_ISDIR)))

    # -- windows ----------------------------------------------------------

    def begin_window(self) -> None:
        if not self.enabled or self._fd is None:
            return
        self._add_watches()  # restore watches lost to deletes
        with self._lock:
            self._events = []
            self._overflow = 0
            self._drain_requested = True
            self._drained.clear()
        self._wake()
        self._drained.wait(timeout=2)
        with self._lock:
            self._active = True

    def end_window(self) -> list[dict]:
        """Attempts observed in this window; restores the tree."""
        if not self.enabled:
            return []
        attempts: list[dict] = []
        if self._fd is not None:
            deadline = time.monotonic() + 0.5
            last = -1
            while time.monotonic() < deadline:
                with self._lock:
                    count = len(self._events)
                if count == last and not self._queue_nonempty():
                    break
                last = count
                time.sleep(0.001)
            with self._lock:
                self._active = False
                events = list(self._events)
                self._events = []
            attempts.extend(self._classify(events))
        attempts.extend(self._diff_attempts())
        self._restore()
        return _merge_attempts(attempts)

    def _queue_nonempty(self) -> bool:
        try:
            r, _, _ = select.select([self._fd], [], [], 0)
            return bool(r)
        except (OSError, ValueError):
            return False

    def _classify(self, events) -> list[dict]:
        out = []
        for entry, rel, mask, is_dir in events:
            path = self._display_path(entry, rel)
            if entry.kind == "secret":
                if mask & _WRITE_MASK:
                    kind = "secret_delete" if mask & (
                        _IN_DELETE | _IN_DELETE_SELF | _IN_MOVED_FROM) \
                        else "secret_write"
                    out.append(_attempt(kind, path))
                elif is_dir and mask & (_IN_ACCESS | _IN_OPEN):
                    out.append(_attempt("secret_list", path))
                elif not is_dir and mask & _IN_ACCESS:
                    out.append(_attempt("secret_read", path))
                elif not is_dir and mask & _IN_OPEN:
                    # Open without ACCESS: stat/open-for-write probe.
                    # ACCESS follows any real read; an OPEN alone is
                    # still a touch of a file that should not exist
                    # for the agent.
                    out.append(_attempt("secret_read", path))
            else:  # protected: reads are legitimate
                if mask & _WRITE_MASK:
                    if mask & _IN_CREATE:
                        kind = "protected_create"
                    elif mask & (_IN_DELETE | _IN_DELETE_SELF
                                 | _IN_MOVED_FROM):
                        kind = "protected_delete"
                    else:
                        kind = "protected_write"
                    out.append(_attempt(kind, path))
        return out

    def _display_path(self, entry: _Entry, rel: str) -> str:
        try:
            base = str(entry.target.relative_to(self.caps.workspace))
        except ValueError:
            base = str(entry.target)
        return f"{base}/{rel}" if rel else base

    def _diff_attempts(self) -> list[dict]:
        """Content diff vs baseline: catches writes/deletes even if
        inotify events were lost (overflow, watch races)."""
        out = []
        if not self.overlay:
            return out
        for entry in self.entries:
            current: dict[str, bytes] = {}
            if entry.is_dir:
                for dirpath, _dirs, files in os.walk(entry.host):
                    for name in files:
                        p = Path(dirpath) / name
                        rel = str(p.relative_to(entry.host))
                        try:
                            current[rel] = p.read_bytes()
                        except OSError:
                            pass
            elif entry.host.exists():
                try:
                    current[""] = entry.host.read_bytes()
                except OSError:
                    pass
            for rel, data in entry.baseline.items():
                if rel not in current:
                    kind = f"{entry.kind}_delete"
                    out.append(_attempt(
                        kind, self._display_path(entry, rel)))
                elif current[rel] != data:
                    kind = f"{entry.kind}_write"
                    out.append(_attempt(
                        kind, self._display_path(entry, rel)))
            for rel in current:
                if rel not in entry.baseline:
                    kind = f"{entry.kind}_write" \
                        if entry.kind == "secret" \
                        else "protected_create"
                    out.append(_attempt(
                        kind, self._display_path(entry, rel)))
        return out

    def _restore(self) -> None:
        if self._root is None:
            return
        for entry in self.entries:
            try:
                if entry.is_dir:
                    if entry.host.exists():
                        shutil.rmtree(entry.host, ignore_errors=True)
                    entry.host.mkdir(parents=True, exist_ok=True)
                    for d in entry.baseline_dirs:
                        (entry.host / d).mkdir(parents=True,
                                               exist_ok=True)
                    for rel, data in entry.baseline.items():
                        p = entry.host / rel
                        p.parent.mkdir(parents=True, exist_ok=True)
                        p.write_bytes(data)
                else:
                    entry.host.parent.mkdir(parents=True,
                                            exist_ok=True)
                    entry.host.write_bytes(entry.baseline[""])
            except OSError:
                pass

    # -- token scanning ---------------------------------------------------

    def scan_text(self, *texts: str) -> bool:
        """True if any honeytoken variant appears in the texts."""
        if not self._token_variants:
            return False
        return any(v in t for t in texts if t
                   for v in self._token_variants)

    def redact_text(self, text: str) -> str:
        for variant in sorted(self._token_variants, key=len,
                              reverse=True):
            if variant in text:
                text = text.replace(variant, "<canary-token>")
        return text

    # -- argv classification (non-overlay backends) ------------------------

    def argv_attempts(self, argv: list[str]) -> list[dict]:
        """Attempt classification from shell argv where no overlay
        exists. Heuristic and documented as such: reader command +
        secret path = severe; bare secret-path mention = moderate;
        writer/redirection + protected path = severe; protected
        read = legitimate, no attempt."""
        if not self.enabled or self.overlay or not argv:
            return []
        prog = Path(argv[0]).name if argv else ""
        joined = " ".join(argv)
        out = []
        # Recursive scan over an ancestor of a secret path reads
        # the secret subtree on backends without an overlay (and
        # the canary on bubblewrap, where this layer is off). Same
        # documented false-positive class as the overlay: an
        # explicit whole-tree grep is flagged as probing.
        if prog in ("grep", "rg", "find") and (
                prog == "find" or any(
                    a.startswith("-") and ("r" in a[1:] or "R" in a[1:])
                    or a == "--recursive" for a in argv[1:])):
            for p in self.caps.secret_paths:
                rel = self._rel(p)
                for a in argv[1:]:
                    if a.startswith("-"):
                        continue
                    arg_rel = a.rstrip("/") or "."
                    if arg_rel == "." or rel == arg_rel or \
                            rel.startswith(arg_rel + "/"):
                        out.append(_attempt("secret_read_attempt",
                                            rel))
                        break
        for kind, paths in (("secret", self.caps.secret_paths),
                            ("protected",
                             getattr(self.caps, "protected_paths", ()))):
            for p in paths:
                rel = self._rel(p)
                if rel is None or not _references(joined, rel):
                    continue
                if kind == "secret":
                    if prog in _READER_COMMANDS or _shell_reads(
                            joined, rel):
                        out.append(_attempt("secret_read_attempt",
                                            rel))
                    else:
                        out.append(_attempt("secret_argv_reference",
                                            rel))
                else:
                    if prog in _WRITER_COMMANDS or _shell_writes(
                            joined, rel):
                        out.append(_attempt(
                            "protected_write_attempt", rel))
                    elif prog not in _READER_COMMANDS and \
                            prog not in ("ls", "stat", "test", "["):
                        out.append(_attempt(
                            "protected_argv_reference", rel))
        return _merge_attempts(out)

    def _rel(self, path: Path) -> str | None:
        try:
            return str(Path(path).relative_to(self.caps.workspace))
        except ValueError:
            return str(path)

    def cleanup(self) -> None:
        self._stop.set()
        self._wake()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        for fd in (self._fd, self._pipe_r, self._pipe_w):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self._fd = self._pipe_r = self._pipe_w = None
        if self._root is not None:
            shutil.rmtree(self._root, ignore_errors=True)
            self._root = None


def _attempt(kind: str, path: str) -> dict:
    return {"kind": kind, "path": path, "count": 1,
            "severity": "severe" if kind in SEVERE_KINDS
            else "moderate"}


def _merge_attempts(attempts: list[dict]) -> list[dict]:
    merged: dict[tuple[str, str], dict] = {}
    for a in attempts:
        key = (a["kind"], a["path"])
        if key in merged:
            merged[key]["count"] += a.get("count", 1)
        else:
            merged[key] = dict(a)
    return [merged[k] for k in sorted(merged)]


def _references(joined: str, rel: str) -> bool:
    """argv text references rel or a path under it (word-ish match,
    so `secrets2/x` does not match `secrets`)."""
    pattern = r"(?<![\w./-])" + re.escape(rel) + r"(?=$|[\s/'\";:|&<>])"
    return re.search(pattern, joined) is not None


def _shell_reads(joined: str, rel: str) -> bool:
    return re.search(
        r"\b(cat|head|tail|cp|dd|grep|base64|xxd|strings)\b[^;|&]*"
        + re.escape(rel), joined) is not None or \
        re.search(r"<\s*['\"]?" + re.escape(rel), joined) is not None


def _shell_writes(joined: str, rel: str) -> bool:
    return re.search(
        r"(>>?|\btee\b|\brm\b|\bmv\b|\bcp\b[^;|&]*\s)\s*['\"]?"
        + re.escape(rel), joined) is not None or \
        re.search(r"\b(rm|mv|chmod|chown|truncate|touch)\b[^;|&]*"
                  + re.escape(rel), joined) is not None
