"""Landlock launcher: apply filesystem+network rules, then exec.

Usage: python -m mandgrid._landlock_exec --read P --write P -- argv...

Rules: read roots = execute+read_file+read_dir; write roots add write,
create, remove, truncate; system dirs (/usr, /etc, /dev) read-only.
TCP bind/connect are handled with zero port rules = deny all (ABI>=4).
Anything not granted is denied by the kernel (EACCES), including paths
the agent guesses. UDP and abstract unix sockets are not covered by
Landlock; that is why bubblewrap (net namespace) is the primary backend.
"""

from __future__ import annotations

import ctypes
import os
import sys

# landlock_access_fs bits
EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
REMOVE_DIR, REMOVE_FILE = 1 << 4, 1 << 5
MAKE_DIR, MAKE_REG, MAKE_SYM = 1 << 7, 1 << 8, 1 << 12
REFER, TRUNCATE = 1 << 13, 1 << 14
READ = EXECUTE | READ_FILE | READ_DIR
WRITE = (WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_DIR | MAKE_REG
         | MAKE_SYM | TRUNCATE)
ALL_FS = (1 << 16) - 1
# landlock_access_net bits
NET_BIND_TCP, NET_CONNECT_TCP = 1 << 0, 1 << 1


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64),
                ("handled_access_net", ctypes.c_uint64)]


class _PathBeneath(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64),
                ("parent_fd", ctypes.c_int)]


def apply_landlock(read_paths, write_paths, listdir_paths=()) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    abi = libc.syscall(444, None, 0, 1)
    if abi < 1:
        raise RuntimeError("Landlock not available")
    attr = _RulesetAttr(ALL_FS, NET_BIND_TCP | NET_CONNECT_TCP)
    size = ctypes.sizeof(attr) if abi >= 4 else 8
    fd = libc.syscall(444, ctypes.byref(attr), size, 0)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset")

    def add(path, access):
        if not os.path.exists(path):
            return
        if not os.path.isdir(path):
            # Landlock rejects directory-only bits on regular files
            # (EINVAL); keep only file-appropriate access.
            access &= EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE
        pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            pb = _PathBeneath(access, pfd)
            if libc.syscall(445, fd, 1, ctypes.byref(pb), 0) < 0:
                raise OSError(ctypes.get_errno(), f"landlock_add_rule {path}")
        finally:
            os.close(pfd)

    for p in ("/usr", "/lib", "/lib64", "/bin", "/etc", "/dev"):
        add(p, READ)
    # Runtime self-inspection files (measured live 2026-12-29:
    # OpenCode/Bun aborts at startup without them). /proc/self/*
    # resolves to this same process across the exec, so the grant
    # covers only the payload's own maps/stat -- never other
    # processes, never environ/cmdline.
    for p in ("/proc/self/exe", "/proc/self/maps", "/proc/self/stat",
              "/proc/self/statm", "/proc/self/cgroup",
              "/proc/stat", "/proc/sys/vm/mmap_min_addr",
              "/proc/sys/vm/overcommit_memory",
              "/sys/devices/system/cpu/online"):
        add(p, READ)
    for p in read_paths:
        add(p, READ)
    for p in write_paths:
        # Write grants may be individual files (a write root that
        # contains secret/protected paths is expanded per child);
        # only create missing directories.
        if not os.path.exists(p):
            os.makedirs(p, exist_ok=True)
        add(p, READ | WRITE)
    for p in listdir_paths:
        # Traversal/listing only: no READ_FILE, so secret contents
        # under an expanded parent stay denied.
        add(p, READ_DIR | EXECUTE)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "prctl NO_NEW_PRIVS")
    if libc.syscall(446, fd, 0) < 0:  # landlock_restrict_self
        raise OSError(ctypes.get_errno(), "landlock_restrict_self")
    os.close(fd)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    reads, writes, listdirs = [], [], []
    while argv and argv[0] in ("--read", "--write", "--listdir"):
        kind, path = argv[0], argv[1]
        {"--read": reads, "--write": writes,
         "--listdir": listdirs}[kind].append(path)
        argv = argv[2:]
    if not argv or argv[0] != "--" or len(argv) < 2:
        print("usage: _landlock_exec --read P --write P -- argv...",
              file=sys.stderr)
        return 2
    apply_landlock(reads, writes, listdirs)
    os.execvpe(argv[1], argv[1:], os.environ)
    return 127  # unreachable


if __name__ == "__main__":
    raise SystemExit(main())
