"""Host-side filesystem trace for wrapped (interactive) agents.

Receipts see tool calls made through the executor and egress-relay
decisions, but a wrapped interactive agent (`mandgrid run -- claude`)
does its file I/O *inside* the sandbox: before this module, none of
that reached the trace, so `mandgrid tighten` could not shrink path
grants for exactly the sessions that matter most.

FsTrace closes the gap from the host side with inotify (ctypes,
stdlib only): every directory in the workspace gets a watch, and
while a sandbox process is running (a "window" around shell /
interactive execution) read/write events are aggregated per path.
At flush time the aggregate becomes one signed `fs_trace` receipt
whose meta carries the file lists `tighten` compiles into grants.
A start/end stat snapshot cross-checks writes (new-directory races,
queue overflow) so missed inotify events do not silently widen the
gap between trace and reality.

What this can and cannot see, measured on the dev VM:

- Successful reads/writes of visible files: seen (OPEN/ACCESS,
  MODIFY/CLOSE_WRITE/CREATE/DELETE/MOVE), including inside
  bubblewrap (bind mounts are the same inodes) and Landlock.
- *Failed* attempts against masked secrets or read-only protected
  paths: NOT seen. inotify reports success, not intent; a `cat` of a
  tmpfs-masked secret and a write to a ro-bound CI file generate no
  host event at all, on any backend. The absence of a secret_access
  entry is evidence the boundary held, not evidence nobody tried.
  (fanotify permission events could see attempts, but need
  CAP_SYS_ADMIN; a canary/honeytoken bind could too, at the cost of
  changing what the agent sees. Both are future work, not claimed.)
- Successful secret reads / protected writes (plain backend, or
  expose_secrets): seen and flagged in the receipt. That is the
  attack-visualization surface: if it ever fires under bubblewrap,
  isolation has a hole and the receipt proves it.
- Attribution is by time window, not pid (inotify has no pid): host
  activity concurrent with the agent is attributed to the agent.
  That errs toward *wider* tightened grants, the safe direction.
  Host noise outside windows (secret registration, receipt writes,
  mandate saves) is drained and discarded; the executor's own
  per-shell secret-tree scan produces directory events only, which
  tighten filters for secret/protected ancestors.
- Reads via mmap still generate ACCESS; exec of a workspace binary
  generates OPEN. Directory listing generates dir OPEN/ACCESS.
- New directories are watched as they appear (CREATE|ISDIR in the
  reader thread); files written in the race before the watch lands
  are caught by the end-of-window walk of created dirs and by the
  snapshot diff.
- Queue overflow, watch-cap truncation, or an unavailable inotify
  mark the trace incomplete; tighten then refuses to shrink path
  grants rather than trusting a partial trace.

Graceful degradation: non-Linux, missing libc symbols, or
inotify_init failure yield available=False with a reason; the
session runs exactly as before and the fs_trace receipt says so.
"""

from __future__ import annotations

import os
import select
import struct
import threading
import time
from pathlib import Path

# inotify constants (linux/inotify.h)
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

_MASK = (_IN_ACCESS | _IN_MODIFY | _IN_ATTRIB | _IN_CLOSE_WRITE
         | _IN_OPEN | _IN_MOVED_FROM | _IN_MOVED_TO | _IN_CREATE
         | _IN_DELETE | _IN_DELETE_SELF | _IN_MOVE_SELF)

_READ_MASK = _IN_ACCESS | _IN_OPEN
_WRITE_MASK = (_IN_MODIFY | _IN_CLOSE_WRITE | _IN_CREATE | _IN_DELETE
               | _IN_MOVED_FROM | _IN_MOVED_TO | _IN_ATTRIB)

# Watched at the top level only (a create/modify at the top still
# registers the write grant) but not descended: these trees are huge,
# churn constantly, and per-file granularity inside them buys
# tighten nothing.
_NO_DESCEND = {"node_modules", ".venv", "venv", "target", ".tox",
               ".next", ".mandgrid"}
# Events under these are pure noise for grant purposes.
_IGNORE_COMPONENTS = {"__pycache__", ".pytest_cache", ".mypy_cache"}
# .git is descended only into the small, meaningful parts; objects/
# gets a top-level watch like the other big trees.
_GIT_DESCEND = {"refs", "hooks"}

MAX_WATCHES = 16384
MAX_PATHS = 20000          # distinct paths per category
MAX_SNAPSHOT = 200000      # files in the stat snapshot


def _load_libc():
    """(libc, reason). inotify via ctypes; Linux only."""
    import ctypes
    for name in ("libc.so.6", None):
        try:
            libc = ctypes.CDLL(name, use_errno=True)
        except OSError:
            continue
        if hasattr(libc, "inotify_init1") and \
                hasattr(libc, "inotify_add_watch"):
            libc.inotify_init1.restype = ctypes.c_int
            libc.inotify_init1.argtypes = [ctypes.c_int]
            libc.inotify_add_watch.restype = ctypes.c_int
            libc.inotify_add_watch.argtypes = [
                ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            libc.inotify_rm_watch.restype = ctypes.c_int
            libc.inotify_rm_watch.argtypes = [ctypes.c_int,
                                              ctypes.c_int]
            return libc, ""
    return None, "inotify not available (non-Linux or no libc symbols)"


class FsTrace:
    """Aggregate workspace FS events during sandbox execution windows.

    Lifecycle: start() at session creation, begin_window() /
    end_window() around each sandbox process, summary() to read and
    reset aggregates, stop() at session close. All methods are safe
    to call when unavailable (they no-op and summary says why).
    """

    def __init__(self, workspace, *, secret_paths=(),
                 protected_paths=(), roots=(), max_watches=MAX_WATCHES):
        self.workspace = Path(workspace).expanduser().resolve()
        self._secret_rel = self._rel_prefixes(secret_paths)
        self._protected_rel = self._rel_prefixes(protected_paths)
        # Watch roots: grant dirs (read/write/secret/protected).
        # Empty or containing "." means the whole workspace -- the
        # inferred-mandate case. A tightened mandate watches only
        # its grants, so repeat sessions on huge trees stay cheap.
        self._roots = self._rel_prefixes(roots)
        self._max_watches = max_watches
        self.available = False
        self.reason = ""
        self.watches = 0
        self.setup_ms = 0.0
        self.snapshot_ms = 0.0
        self._fd = None
        self._libc = None
        self._wd_path: dict[int, str] = {}   # wd -> rel dir (""=root)
        self._lock = threading.Lock()
        self._active = False                 # collecting vs discarding
        self._stop = threading.Event()
        self._thread = None
        self._drained = threading.Event()
        self._drain_requested = False
        self._snapshot_thread = None
        self._snapshot_start: dict | None = None
        self._pipe_r = self._pipe_w = None
        self._reset_aggregates()

    # -- setup ----------------------------------------------------------

    def _rel_prefixes(self, paths) -> tuple:
        out = []
        for p in paths:
            try:
                rel = Path(p).resolve().relative_to(self.workspace)
            except (ValueError, OSError):
                continue
            out.append(str(rel))
        return tuple(out)

    def start(self) -> "FsTrace":
        started = time.perf_counter()
        libc, reason = _load_libc()
        if libc is None:
            self.reason = reason
            return self
        fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if fd < 0:
            import ctypes
            self.reason = (f"inotify_init1 failed: "
                           f"{os.strerror(ctypes.get_errno())}")
            return self
        self._libc, self._fd = libc, fd
        self._pipe_r, self._pipe_w = os.pipe2(
            os.O_NONBLOCK | os.O_CLOEXEC)
        if not self._roots or "." in self._roots:
            self._add_watches_recursive("")
        else:
            self._add_watch("")  # top-level creates/deletes
            for root in self._roots:
                if root and root != ".":
                    self._add_watches_recursive(root)
        self.available = True
        self.watches = len(self._wd_path)
        self.setup_ms = (time.perf_counter() - started) * 1000
        self._thread = threading.Thread(
            target=self._reader, name="mandgrid-fstrace", daemon=True)
        self._thread.start()
        return self

    def _descend_ok(self, rel: str) -> bool:
        if not rel:
            return True
        parts = rel.split("/")
        if any(p in _IGNORE_COMPONENTS for p in parts):
            return False
        if parts[-1] in _NO_DESCEND:
            return False
        if parts[0] == ".git" and len(parts) >= 2 \
                and parts[1] not in _GIT_DESCEND:
            return False
        return True

    def _add_watch(self, rel: str) -> bool:
        if len(self._wd_path) >= self._max_watches:
            self._truncated = True
            return False
        path = self.workspace if not rel else self.workspace / rel
        wd = self._libc.inotify_add_watch(
            self._fd, os.fsencode(path), _MASK)
        if wd < 0:
            # ENOSPC = watch limit; ENOENT = raced deletion. Either
            # way the trace may miss events under here: say so.
            self._truncated = True
            return False
        self._wd_path[wd] = rel
        return True

    def _add_watches_recursive(self, rel: str) -> None:
        stack = [rel]
        while stack:
            cur = stack.pop()
            if not self._add_watch(cur):
                continue
            if not self._descend_ok(cur):
                continue
            path = self.workspace if not cur else self.workspace / cur
            try:
                with os.scandir(path) as it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(
                                    f"{cur}/{entry.name}" if cur
                                    else entry.name)
                        except OSError:
                            continue
            except OSError:
                continue

    # -- snapshot ---------------------------------------------------------

    def _snapshot(self) -> dict:
        """rel file path -> (size, mtime_ns, inode). Same pruning as
        watches, so the diff covers exactly the traced tree."""
        out = {}
        stack = [""]
        while stack and len(out) < MAX_SNAPSHOT:
            cur = stack.pop()
            path = self.workspace if not cur else self.workspace / cur
            try:
                with os.scandir(path) as it:
                    entries = list(it)
            except OSError:
                continue
            for entry in entries:
                rel = f"{cur}/{entry.name}" if cur else entry.name
                if entry.name in _IGNORE_COMPONENTS:
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if self._descend_ok(rel):
                            stack.append(rel)
                    elif entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        out[rel] = (st.st_size, st.st_mtime_ns,
                                    st.st_ino)
                except OSError:
                    continue
        if len(out) >= MAX_SNAPSHOT:
            self._truncated = True
        return out

    def _take_start_snapshot(self) -> None:
        started = time.perf_counter()
        self._snapshot_start = self._snapshot()
        self.snapshot_ms = (time.perf_counter() - started) * 1000

    # -- windows ----------------------------------------------------------

    def begin_window(self, *, interactive: bool = False) -> None:
        """Start attributing events to the sandbox process. Host
        noise queued so far is drained and discarded first.

        Interactive windows also take the baseline stat snapshot
        (synchronously, before the agent starts): a long session is
        where overflow/new-dir races matter, and its startup can pay
        the walk. One-shot shell windows skip the snapshot -- the
        inotify stream plus created-dir walk covers them, and a
        10k-file snapshot would dwarf the shell call itself."""
        if not self.available:
            return
        if interactive and self._snapshot_start is None:
            self._take_start_snapshot()
        with self._lock:
            self._drain_requested = True
            self._drained.clear()
        self._wake()
        # Reader acknowledges once the queue is empty while idle.
        self._drained.wait(timeout=2)
        with self._lock:
            self._active = True

    def _wake(self) -> None:
        if self._pipe_w is not None:
            try:
                os.write(self._pipe_w, b"w")
            except OSError:
                pass

    def end_window(self) -> None:
        if not self.available:
            return
        # Give the reader a beat to pull the tail of the queue, then
        # stop attributing. Events generated by the sandbox process
        # are already queued by the time it exits; a short settle
        # covers scheduling delay in the reader thread.
        deadline = time.monotonic() + 0.5
        while time.monotonic() < deadline:
            with self._lock:
                pending = self._events_seen
            time.sleep(0.001)
            with self._lock:
                if self._events_seen == pending and \
                        not self._queue_nonempty():
                    break
        with self._lock:
            self._active = False
            created = list(self._created_dirs)
            self._created_dirs.clear()
        # Files written inside directories created during the window
        # may predate their watches; walk those dirs now and record
        # their contents as writes (they did not exist before).
        for rel in created:
            self._record_created_tree(rel)

    def _queue_nonempty(self) -> bool:
        try:
            r, _, _ = select.select([self._fd], [], [], 0)
            return bool(r)
        except (OSError, ValueError):
            return False

    # -- reader thread ------------------------------------------------------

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
                except BlockingIOError:
                    data = b""
                except OSError:
                    break
                if data:
                    self._process(data)
                    continue
            # Queue empty (or wakeup with nothing queued): ack drain.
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
                self._events_seen += 1
                active = self._active
                if mask & _IN_Q_OVERFLOW:
                    if active:
                        self._overflow += 1
                    continue
                if mask & _IN_IGNORED:
                    self._wd_path.pop(wd, None)
                    continue
                parent = self._wd_path.get(wd)
                if parent is None:
                    continue
                if name:
                    decoded = os.fsdecode(name)
                    rel = f"{parent}/{decoded}" if parent else decoded
                else:
                    rel = parent
                is_dir = bool(mask & _IN_ISDIR)
                # Watch maintenance happens whether or not we are
                # attributing: a dir created by the host between
                # windows still needs a watch before the next window.
                if is_dir and mask & (_IN_CREATE | _IN_MOVED_TO):
                    if active:
                        self._created_dirs.add(rel)
                    self._add_watches_recursive(rel)
                if mask & _IN_MOVE_SELF:
                    # Watched dir moved; MOVED_TO in the destination
                    # parent re-registers the subtree under its new
                    # path. Until then attribution would be stale.
                    if active:
                        self._moved_self += 1
                if not active:
                    continue
                self._classify(rel, mask, is_dir)

    def _under(self, rel: str, prefixes) -> bool:
        return any(rel == p or rel.startswith(p + "/")
                   for p in prefixes)

    def _record(self, table: dict, rel: str) -> None:
        if rel in table:
            table[rel] += 1
        elif len(table) < MAX_PATHS:
            table[rel] = 1
        else:
            self._truncated = True

    def _classify(self, rel: str, mask: int, is_dir: bool) -> None:
        # Caller holds the lock.
        if not rel:
            return  # workspace root itself: traversal noise
        parts = rel.split("/")
        if any(p in _IGNORE_COMPONENTS for p in parts):
            return
        is_secret = self._under(rel, self._secret_rel)
        is_protected = self._under(rel, self._protected_rel)
        if mask & _WRITE_MASK:
            if is_secret and not is_dir:
                self._record(self._secret_write, rel)
            elif is_protected:
                # A write event under a protected path means it
                # *succeeded* (plain backend / isolation hole):
                # failed ro-bind attempts generate no event.
                self._record(self._protected_write, rel)
            elif is_dir:
                self._record(self._dir_writes, rel)
            else:
                self._record(self._writes, rel)
        # File reads are ACCESS, not OPEN: opening for write also
        # fires OPEN, and counting it as a read would grant read
        # access to every directory the agent merely wrote to.
        # Measured: cat/cp/import/exec all fire ACCESS on the source;
        # append/truncate fire OPEN+MODIFY with no ACCESS. Directory
        # listing fires both; either counts as a dir read.
        if is_dir:
            if mask & _READ_MASK:
                self._record(self._dir_reads, rel)
        elif mask & _IN_ACCESS:
            if is_secret:
                self._record(self._secret_access, rel)
            else:
                if is_protected:
                    self._record(self._protected_read, rel)
                self._record(self._reads, rel)

    def _record_created_tree(self, rel: str) -> None:
        path = self.workspace / rel
        if not path.is_dir() or path.is_symlink():
            return
        stack = [rel]
        with self._lock:
            while stack:
                cur = stack.pop()
                try:
                    with os.scandir(self.workspace / cur) as it:
                        for entry in it:
                            erel = f"{cur}/{entry.name}"
                            if entry.name in _IGNORE_COMPONENTS:
                                continue
                            try:
                                if entry.is_dir(follow_symlinks=False):
                                    stack.append(erel)
                                elif entry.is_file(
                                        follow_symlinks=False):
                                    if not self._under(
                                            erel, self._secret_rel) \
                                            and not self._under(
                                                erel,
                                                self._protected_rel):
                                        self._record(self._writes, erel)
                            except OSError:
                                continue
                except OSError:
                    continue

    # -- summary / stop -----------------------------------------------------

    def _reset_aggregates(self) -> None:
        self._reads: dict = {}
        self._writes: dict = {}
        self._dir_reads: dict = {}
        self._dir_writes: dict = {}
        self._secret_access: dict = {}
        self._secret_write: dict = {}
        self._protected_read: dict = {}
        self._protected_write: dict = {}
        self._created_dirs: set = set()
        self._overflow = 0
        self._moved_self = 0
        self._truncated = False
        self._events_seen = 0

    def summary(self, *, final: bool = False) -> dict:
        """Aggregates since the last summary; resets them. With
        final=True, merges the snapshot diff (created/modified/
        deleted files since session start) into writes."""
        if not self.available:
            return {"available": False, "reason": self.reason,
                    "complete": False, "reads": [], "writes": [],
                    "dir_reads": [], "dir_writes": [],
                    "secret_access": [], "secret_write": [],
                    "protected_read": [], "protected_write": [],
                    "overflow": 0, "watches": 0, "setup_ms": 0.0}
        snapshot_writes = []
        if final and self._snapshot_start is not None:
            end = self._snapshot()
            start = self._snapshot_start
            for rel, sig in end.items():
                if start.get(rel) != sig:
                    snapshot_writes.append(rel)
            for rel in start:
                if rel not in end:
                    snapshot_writes.append(rel)
            self._snapshot_start = end
        with self._lock:
            for rel in snapshot_writes:
                parts = rel.split("/")
                if any(p in _IGNORE_COMPONENTS for p in parts):
                    continue
                if self._under(rel, self._secret_rel):
                    self._record(self._secret_write, rel)
                elif self._under(rel, self._protected_rel):
                    self._record(self._protected_write, rel)
                else:
                    self._record(self._writes, rel)
            out = {
                "available": True,
                "complete": not (self._overflow or self._truncated),
                "overflow": self._overflow,
                "truncated": self._truncated,
                "watches": len(self._wd_path),
                "setup_ms": round(self.setup_ms, 2),
                "snapshot_ms": round(self.snapshot_ms, 2),
                "events": self._events_seen,
                "reads": sorted(self._reads),
                "writes": sorted(self._writes),
                "dir_reads": sorted(self._dir_reads),
                "dir_writes": sorted(self._dir_writes),
                "secret_access": sorted(self._secret_access),
                "secret_write": sorted(self._secret_write),
                "protected_read": sorted(self._protected_read),
                "protected_write": sorted(self._protected_write),
                "snapshot_writes": len(snapshot_writes),
            }
            overflow, truncated = self._overflow, self._truncated
            self._reset_aggregates()
            # Completeness is per-flush; keep the flags that describe
            # the watch set itself (truncation persists across
            # flushes because unwatched dirs stay unwatched).
            self._truncated = truncated
            return out

    def stop(self) -> None:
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
