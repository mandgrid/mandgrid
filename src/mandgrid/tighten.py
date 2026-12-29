"""Trace -> least-privilege mandate (`mandgrid tighten`).

The inferred mandate is deliberately broad (read/write the whole
project) so first run has zero friction. The moat is what happens
next: every session leaves signed receipts, and the receipts are a
trace of what the agent *actually* used. Tightening compiles that
trace into a minimal mandate -- only the commands, hosts, and
directories that were exercised -- so approval fatigue is replaced
by a one-time confirmation and a mandate that shrinks to fit the
work instead of growing by exception.

Wrapped interactive agents (`mandgrid run -- claude`) do their file
I/O inside the sandbox, invisible to tool receipts. Host-side FS
tracing (mandgrid.fstrace, inotify) closes that: fs_trace receipts
carry the files actually read/written during sandbox windows, and
tightening compiles them into path grants like any other trace.

Honest limits: inotify reports successful access, not attempts --
a blocked secret read or protected write leaves no host event, so
the trace cannot show attacks that failed (it flags successful
secret reads / protected writes, which under bubblewrap should
never happen). Attribution is by time window, not pid. If a trace
is incomplete (queue overflow, watch truncation, inotify
unavailable), tightening refuses to shrink path grants rather than
trusting a partial trace; commands/hosts still shrink from the
executor receipts, which are exact.
"""

from __future__ import annotations

import json
import os
import shlex
import urllib.parse
from pathlib import Path

_WRITE_CMDS = {"rm", "mv", "cp", "mkdir", "touch", "chmod", "tee",
               "ln", "truncate"}
_GIT_WRITE = {"add", "commit", "checkout", "switch", "merge",
              "rebase", "reset", "stash", "pull", "push", "clone",
              "init", "rm", "mv", "apply", "cherry-pick"}
_PKG_WRITE_DIR = {"npm": "node_modules", "yarn": "node_modules",
                  "pnpm": "node_modules", "cargo": "target",
                  "go": "vendor"}
_PKG_INSTALL = {"install", "add", "ci", "update", "build", "get",
                "mod"}


def _rel_dir(workspace: Path, path: Path) -> str | None:
    """Workspace-relative directory grant covering `path`."""
    try:
        rel = path.resolve().relative_to(workspace.resolve())
    except ValueError:
        return None
    if str(rel) == ".":
        return "."
    # Grant the containing directory (file grants break bind-mount
    # write semantics); a directory argument grants itself.
    if path.suffix or (path.exists() and path.is_file()):
        rel = rel.parent
    return str(rel) if str(rel) else "."


def _minimal(dirs) -> list[str]:
    out = []
    for d in sorted(set(dirs), key=len):
        if d == ".":
            return ["."]
        if any(d == o or d.startswith(o + "/") for o in out):
            continue
        out.append(d)
    return sorted(out)


def trace_usage(receipts, workspace) -> dict:
    """Aggregate what executed receipts actually used."""
    ws = Path(workspace).expanduser().resolve()
    commands, hosts, reads, writes = set(), set(), set(), set()
    exact_read_dirs = set()  # dirs from actual file reads, not listings
    dir_read_dirs = set()    # dirs only listed/traversed (weak signal)
    shell_reads, shell_writes = set(), set()  # argv heuristic, see below
    executed = refused = 0
    fs = {"receipts": 0, "complete": True, "files_read": 0,
          "files_written": 0, "secret_access": set(),
          "secret_write": set(), "protected_write": set(),
          "unavailable": False}
    for r in receipts:
        if r.get("decision") != "executed":
            refused += 1
            continue
        executed += 1
        tool, detail = r.get("tool", ""), r.get("detail", "")
        if tool == "fs_trace":
            meta = (r.get("meta") or {}).get("fs_trace") or {}
            fs["receipts"] += 1
            if not meta.get("available", True):
                fs["unavailable"] = True
                fs["complete"] = False
            elif not meta.get("complete", True):
                fs["complete"] = False
            fs["files_read"] += len(meta.get("reads") or [])
            fs["files_written"] += len(meta.get("writes") or [])
            fs["secret_access"].update(meta.get("secret_access") or [])
            fs["secret_write"].update(meta.get("secret_write") or [])
            fs["protected_write"].update(
                meta.get("protected_write") or [])
            for rel in meta.get("reads") or []:
                d = _rel_dir(ws, ws / rel)
                if d:
                    reads.add(d)
                    exact_read_dirs.add(d)
            for rel in meta.get("writes") or []:
                d = _rel_dir(ws, ws / rel)
                if d:
                    writes.add(d)
            for rel in meta.get("dir_writes") or []:
                # Grant the directory itself, not its parent:
                # granting the parent of a top-level build/ would
                # keep write="." and defeat tightening entirely.
                # Recreating a deleted top-level dir then needs a
                # refusal-time grant -- the right trade.
                writes.add(rel)
            for rel in meta.get("dir_reads") or []:
                # Directory listing is a weak read signal and the
                # executor's own per-shell secret/protected scans
                # generate dir events for those trees; root listing
                # is traversal noise. File reads are exact and are
                # handled above.
                if rel in ("", "."):
                    continue
                reads.add(rel)
                dir_read_dirs.add(rel)
            continue
        if tool == "read_file":
            d = _rel_dir(ws, Path(detail))
            if d:
                reads.add(d)
                exact_read_dirs.add(d)
        elif tool in ("write_file", "delete_file"):
            d = _rel_dir(ws, Path(detail))
            if d:
                writes.add(d)
        elif tool in ("http_fetch", "http_post"):
            host = urllib.parse.urlparse(detail).hostname
            if host:
                hosts.add(host.lower())
        elif tool == "egress":
            if detail:
                hosts.add(detail.lower())
        elif tool == "shell":
            try:
                argv = shlex.split(detail)
            except ValueError:
                argv = detail.split()
            if not argv:
                continue
            prog, args = argv[0], argv[1:]
            commands.add(prog)
            path_args = []
            for a in args:
                if a.startswith("-") or "://" in a:
                    if "://" in a:
                        host = urllib.parse.urlparse(a).hostname
                        if host:
                            hosts.add(host.lower())
                    continue
                p = Path(a)
                cand = p if p.is_absolute() else ws / p
                if "/" in a or cand.exists():
                    path_args.append(cand)
            if prog in _WRITE_CMDS:
                target = shell_writes
            else:
                target = shell_reads
            for cand in path_args:
                d = _rel_dir(ws, cand)
                if d:
                    target.add(d)
            if prog == "git" and args and args[0] in _GIT_WRITE:
                shell_writes.add(".git")
                shell_reads.add(".")
            if prog in _PKG_WRITE_DIR and args \
                    and args[0] in _PKG_INSTALL:
                shell_writes.add(_PKG_WRITE_DIR[prog])
            if not path_args and prog in ("ls", "find", "grep",
                                          "git", "pwd"):
                shell_reads.add(".")
    # Shell argv path inference is a heuristic (it misreads `sh -c`
    # strings and grants "." for bare git/ls). When a complete FS
    # trace exists it is exact and supersedes the heuristic; without
    # one (old receipts, inotify unavailable) the heuristic is all
    # there is. Commands/hosts always come from executor receipts.
    if not (fs["receipts"] and fs["complete"]):
        reads |= shell_reads
        writes |= shell_writes
    return {"commands": commands, "hosts": hosts, "reads": reads,
            "writes": writes, "executed": executed, "refused": refused,
            "fs_trace": fs, "exact_read_dirs": exact_read_dirs,
            "dir_read_dirs": dir_read_dirs}


def _count_files(workspace: Path, dirs, exclude) -> int:
    """Files reachable under `dirs` minus excluded (secret/protected)
    subtrees -- the concrete blast-radius number."""
    total = 0
    for d in dirs:
        if d in exclude:
            continue
        root = workspace if d == "." else workspace / d
        if root.is_file():
            total += 1
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            rel = Path(dirpath).relative_to(workspace)
            dirnames[:] = [x for x in dirnames
                           if x not in (".git", "node_modules",
                                        ".venv", ".mandgrid",
                                        "__pycache__")
                           and str(rel / x) not in exclude]
            total += len(filenames)
    return total


def tighten(spec: dict, receipts, *, keep_commands=()) -> tuple[dict, dict]:
    """(tightened_spec, report). Only exercised capability survives."""
    ws = Path(spec["workspace"]).expanduser().resolve()
    used = trace_usage(receipts, ws)
    granted_cmds = spec.get("commands") or {}
    keep = set(keep_commands)
    commands = {c: granted_cmds[c] for c in sorted(used["commands"] | keep)
                if c in granted_cmds}
    hosts = sorted(h for h in used["hosts"]
                   if h in (spec.get("hosts") or []))
    fs = used.get("fs_trace") or {}
    # Prune dir-listing noise: the secret dir itself and ancestors of
    # secret/protected paths appear in dir_reads from the executor's
    # own scans (and from agent listings, a weak signal). File reads
    # under protected paths keep their containing dir; secret file
    # reads are flagged, never granted.
    noise = set()
    for p in (spec.get("secret_paths") or []) + \
            (spec.get("protected_paths") or []):
        noise.add(p)
        parent = Path(p).parent
        while str(parent) not in ("", "."):
            noise.add(str(parent))
            parent = parent.parent
    exact = used.get("exact_read_dirs") or set()
    dir_only = used.get("dir_read_dirs") or set()
    write_set = set(used["writes"])
    read_set = set()
    for d in used["reads"]:
        if d in noise and d not in exact:
            continue
        # Writing into a directory generates dir OPEN/ACCESS events;
        # a dir that was only traversed-to-write and never had a
        # file read does not need a read grant.
        if d in dir_only and d not in exact and any(
                d == w or d.startswith(w + "/") for w in write_set):
            continue
        read_set.add(d)
    reads = _minimal(read_set)
    writes = _minimal(used["writes"])
    paths_kept = False
    if fs.get("receipts") and not fs.get("complete", True):
        # Partial FS trace: shrinking paths on it could break the
        # agent's real work (or worse, look safe while unobserved
        # access continues). Keep the original grants; commands and
        # hosts still shrink from exact executor receipts.
        reads = list(spec.get("read_paths") or [])
        writes = list(spec.get("write_paths") or [])
        paths_kept = True
    # Secrets always stay secret. Dropping a secret_path just
    # because today's tightened grants do not reach it would expose
    # it the day a refusal-time grant grows back to "." -- the
    # mandate would have forgotten it was ever secret. The compiler
    # requires secrets under a read grant, so add the secret path
    # itself to reads (it is masked there; readable-file counts
    # exclude secret subtrees).
    secrets = list(spec.get("secret_paths") or [])
    for s in secrets:
        if not any(s == d or s.startswith(d + "/") or d == "."
                   for d in reads):
            reads = _minimal(reads + [s])
    new = dict(spec)
    new.update({
        "read_paths": reads,
        "write_paths": writes,
        "secret_paths": secrets,
        "hosts": hosts,
        "commands": commands,
        "budget_calls": max(100, used["executed"] * 3),
        "_inferred": False,
        "_tightened_from_trace": used["executed"],
    })

    def pct(before, after):
        return round(100 * (1 - after / before), 1) if before else 0.0

    excl_r = set(spec.get("secret_paths") or [])
    excl_w = excl_r | set(spec.get("protected_paths") or [])
    files_r_before = _count_files(ws, spec.get("read_paths") or ["."],
                                  excl_r)
    files_r_after = _count_files(ws, reads, excl_r)
    files_w_before = _count_files(ws, spec.get("write_paths") or [],
                                  excl_w)
    files_w_after = _count_files(ws, writes, excl_w)
    report = {
        "executed_receipts": used["executed"],
        "refused_receipts": used["refused"],
        "commands": {"before": len(granted_cmds), "after": len(commands),
                     "reduction_pct": pct(len(granted_cmds),
                                          len(commands))},
        "hosts": {"before": len(spec.get("hosts") or []),
                  "after": len(hosts),
                  "reduction_pct": pct(len(spec.get("hosts") or []),
                                       len(hosts))},
        "readable_files": {"before": files_r_before,
                           "after": files_r_after,
                           "reduction_pct": pct(files_r_before,
                                                files_r_after)},
        "writable_files": {"before": files_w_before,
                           "after": files_w_after,
                           "reduction_pct": pct(files_w_before,
                                                files_w_after)},
        "read_paths": reads, "write_paths": writes,
        "kept_commands": sorted(keep & set(granted_cmds)),
        "fs_trace": {
            "receipts": fs.get("receipts", 0),
            "complete": fs.get("complete", True),
            "unavailable": fs.get("unavailable", False),
            "files_read": fs.get("files_read", 0),
            "files_written": fs.get("files_written", 0),
            "secret_access": sorted(fs.get("secret_access") or []),
            "secret_write": sorted(fs.get("secret_write") or []),
            "protected_write": sorted(
                fs.get("protected_write") or []),
            "paths_kept_incomplete_trace": paths_kept,
        },
    }
    return new, report


def load_receipts(path) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    return [json.loads(line) for line in p.read_text().splitlines()
            if line.strip()]


# ------------------------------------------------------- approval model
#
# Synthetic but explicit: a "typical agent task" is a sequence of
# tool calls. Vanilla Claude Code (default permission mode) prompts
# for: bash commands not on the user's allowlist, and file edits.
# Reads/searches are auto-approved. We model the novel-bash fraction
# and edit count per scenario; Mandgrid prompts once at first run
# (mandate confirmation) plus once per genuinely new capability
# (refusal-time approval). Numbers are a model, not a measurement --
# the measured anchor from the field is that ~97% of prompts get
# approved anyway (approval-ledger audit, 2026-12-26), i.e. the
# prompts cost attention without buying much safety.

SCENARIOS = [
    # name, tool_calls, bash, novel_bash, edits, new_capabilities
    ("bugfix (30 calls)", 30, 12, 7, 4, 0),
    ("feature (80 calls)", 80, 34, 19, 14, 1),
    ("refactor+tests (150 calls)", 150, 58, 31, 36, 2),
]


def approval_model() -> list[dict]:
    rows = []
    for name, calls, bash, novel, edits, new_caps in SCENARIOS:
        vanilla = novel + edits
        mandgrid_first = 1 + new_caps
        mandgrid_repeat = new_caps
        rows.append({
            "scenario": name, "tool_calls": calls,
            "vanilla_prompts": vanilla,
            "mandgrid_first_run_prompts": mandgrid_first,
            "mandgrid_repeat_prompts": mandgrid_repeat,
            "reduction_first_pct": round(
                100 * (1 - mandgrid_first / vanilla), 1),
            "reduction_repeat_pct": round(
                100 * (1 - mandgrid_repeat / vanilla), 1)
            if vanilla else 0.0,
        })
    return rows


def format_report(report: dict) -> str:
    lines = [
        f"Trace: {report['executed_receipts']} executed receipts "
        f"({report['refused_receipts']} refused)",
    ]
    for key, label in (("commands", "commands"), ("hosts", "hosts"),
                       ("readable_files", "readable files"),
                       ("writable_files", "writable files")):
        r = report[key]
        lines.append(
            f"  {label:<16} {r['before']} -> {r['after']}  "
            f"(-{r['reduction_pct']}%)")
    lines.append(f"  read_paths       {report['read_paths']}")
    lines.append(f"  write_paths      {report['write_paths']}")
    fs = report.get("fs_trace") or {}
    if fs.get("receipts"):
        lines.append(
            f"  fs trace         {fs['receipts']} receipt(s), "
            f"{fs['files_read']} files read, "
            f"{fs['files_written']} written"
            + ("" if fs["complete"] else "  [INCOMPLETE]"))
        if fs.get("paths_kept_incomplete_trace"):
            lines.append(
                "  WARNING: FS trace incomplete; path grants kept "
                "unshrunk (commands/hosts still tightened)")
        for label, key in (("SECRET READ", "secret_access"),
                           ("SECRET WRITE", "secret_write"),
                           ("PROTECTED WRITE", "protected_write")):
            if fs.get(key):
                lines.append(f"  WARNING: {label} succeeded: "
                             f"{fs[key]}")
    return "\n".join(lines)
