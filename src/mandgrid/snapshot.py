"""Pre-run workspace snapshot + one-command undo.

The mandate stops out-of-scope destruction; it does not stop an
agent deleting files it was legitimately granted write access to.
This layer makes in-scope destruction *recoverable and visible*
instead of trying to judge intent:

- At session start, every file under the write roots is copied to
  ``.mandgrid/snapshots/<id>/`` (protected, agent-unwritable).
  Secret and protected paths are never copied -- a snapshot must
  not become a second copy of the secret. In a git repo, file
  enumeration uses ``git ls-files`` (tracked + untracked, ignored
  files skipped, so node_modules/build output cost nothing);
  outside git, a walk skips heavy directories.
- At session close, the workspace is diffed against the snapshot:
  added / modified / deleted, recorded as a signed receipt, with
  a destructive flag (mass deletion, or important files deleted).
- ``mandgrid undo`` restores exactly the recorded diff: deleted
  and modified files come back, added files are removed. Files
  changed *after* the session are skipped unless --force, so undo
  never silently eats the user's own later edits.

Limits, stated plainly: per-file cap 32 MiB, total cap 256 MiB;
files over the cap are recorded as skipped and are NOT restorable
(the diff still reports their deletion). Symlinks are recorded by
target, not followed. Only the last few snapshots are kept.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
import uuid
from pathlib import Path

MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
KEEP_SNAPSHOTS = 5
SKIP_DIRS = {".git", ".mandgrid", "node_modules", "__pycache__",
             ".venv", "venv", "dist", "build", "target", ".next"}
IMPORTANT_NAMES = {
    "readme.md", "pyproject.toml", "package.json", "cargo.toml",
    "go.mod", "makefile", "dockerfile", "requirements.txt",
    "tsconfig.json", ".gitignore", "license", "license.md",
}
IMPORTANT_SUFFIXES = {".py", ".js", ".ts", ".tsx", ".rs", ".go",
                      ".java", ".c", ".cpp", ".h", ".md", ".toml",
                      ".yaml", ".yml", ".json"}


def _hash(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _under(path: Path, roots) -> bool:
    return any(path == r or r in path.parents for r in roots)


class WorkspaceSnapshot:
    """Copy-on-start snapshot of the write roots + diff + undo."""

    def __init__(self, workspace, write_roots, *, exclude=(),
                 store=None):
        self.workspace = Path(workspace).resolve()
        def _abs(p):
            p = Path(p)
            return (p if p.is_absolute()
                    else self.workspace / p).resolve()
        self.write_roots = [_abs(p) for p in write_roots]
        self.exclude = [_abs(p) for p in exclude]
        self.store = Path(store) if store else \
            self.workspace / ".mandgrid" / "snapshots"
        self.id = time.strftime("%Y%m%dT%H%M%S") + "-" + \
            uuid.uuid4().hex[:8]
        self.dir = self.store / self.id
        self.manifest: dict = {}
        self.diff: dict | None = None

    # -- enumeration -------------------------------------------------
    def _enumerate(self):
        """Workspace-relative file paths under the write roots."""
        rels = set()
        git = self._git_files()
        if git is not None:
            candidates = git
        else:
            candidates = []
            for root in self.write_roots:
                if root.is_file():
                    candidates.append(root)
                    continue
                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames[:] = [d for d in dirnames
                                   if d not in SKIP_DIRS]
                    for name in filenames:
                        candidates.append(Path(dirpath) / name)
        for p in candidates:
            p = Path(p)
            if not p.is_absolute():
                p = self.workspace / p
            try:
                rel = p.resolve().relative_to(self.workspace) \
                    if not p.is_symlink() else \
                    Path(os.path.relpath(p, self.workspace))
            except ValueError:
                continue
            if rel.parts and rel.parts[0] in SKIP_DIRS:
                continue
            if not _under((self.workspace / rel).resolve()
                          if not p.is_symlink() else
                          self.workspace / rel, self.write_roots) \
                    and not _under(self.workspace / rel,
                                   self.write_roots):
                continue
            if _under(self.workspace / rel, self.exclude):
                continue
            rels.add(str(rel))
        return sorted(rels)

    def _git_files(self):
        if not (self.workspace / ".git").exists():
            return None
        try:
            out = subprocess.run(
                ["git", "-C", str(self.workspace), "ls-files",
                 "--cached", "--others", "--exclude-standard", "-z"],
                capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if out.returncode != 0:
            return None
        return [p for p in out.stdout.decode("utf-8", "replace")
                .split("\0") if p]

    # -- lifecycle ---------------------------------------------------
    def take(self) -> dict:
        files = {}
        total = 0
        (self.dir / "files").mkdir(parents=True, exist_ok=True)
        for rel in self._enumerate():
            src = self.workspace / rel
            try:
                if src.is_symlink():
                    files[rel] = {"symlink": os.readlink(src)}
                    continue
                size = src.stat().st_size
            except OSError:
                continue
            if size > MAX_FILE_BYTES or \
                    total + size > MAX_TOTAL_BYTES:
                files[rel] = {"skipped": "size cap", "size": size}
                continue
            dst = self.dir / "files" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copy2(src, dst)
            except OSError:
                files[rel] = {"skipped": "copy failed", "size": size}
                continue
            total += size
            files[rel] = {"sha256": _hash(dst), "size": size}
        self.manifest = {
            "schema": "mandgrid-snapshot/1", "id": self.id,
            "created_at": time.time(), "workspace": str(self.workspace),
            "files": files, "total_bytes": total,
        }
        (self.dir / "manifest.json").write_text(
            json.dumps(self.manifest, indent=1, sort_keys=True))
        self._prune()
        return self.manifest

    def _prune(self):
        try:
            snaps = sorted(p for p in self.store.iterdir()
                           if p.is_dir())
        except OSError:
            return
        for old in snaps[:-KEEP_SNAPSHOTS]:
            shutil.rmtree(old, ignore_errors=True)

    def compute_diff(self) -> dict:
        before = self.manifest.get("files", {})
        now = {}
        for rel in self._enumerate():
            p = self.workspace / rel
            try:
                if p.is_symlink():
                    now[rel] = {"symlink": os.readlink(p)}
                elif p.is_file():
                    now[rel] = {"sha256": _hash(p),
                                "size": p.stat().st_size}
            except OSError:
                continue
        added = sorted(set(now) - set(before))
        deleted = sorted(set(before) - set(now))
        modified = sorted(
            rel for rel in set(now) & set(before)
            if now[rel].get("sha256") != before[rel].get("sha256")
            or now[rel].get("symlink") != before[rel].get("symlink"))
        important_deleted = [
            rel for rel in deleted
            if Path(rel).name.lower() in IMPORTANT_NAMES
            or Path(rel).suffix.lower() in IMPORTANT_SUFFIXES]
        destructive = bool(
            len(deleted) >= 10
            or (before and len(deleted) / len(before) >= 0.2
                and len(deleted) >= 3)
            or important_deleted)
        self.diff = {
            "snapshot_id": self.id, "added": added,
            "modified": modified, "deleted": deleted,
            "important_deleted": important_deleted,
            "destructive": destructive,
            "post_hashes": {rel: now[rel].get("sha256")
                            for rel in added + modified},
            "skipped": sorted(rel for rel, v in before.items()
                              if "skipped" in v),
        }
        (self.dir / "diff.json").write_text(
            json.dumps(self.diff, indent=1, sort_keys=True))
        return self.diff

    def summary_lines(self) -> list:
        d = self.diff or {}
        lines = []
        if d.get("added") or d.get("modified") or d.get("deleted"):
            lines.append(
                f"[mandgrid] workspace diff: "
                f"+{len(d['added'])} added · "
                f"~{len(d['modified'])} modified · "
                f"-{len(d['deleted'])} deleted "
                f"(snapshot {self.id})")
            lines.append("[mandgrid] undo this run:  mandgrid undo")
        if d.get("destructive"):
            lines.append(
                "[mandgrid] WARNING: destructive change detected: "
                f"{len(d['deleted'])} file(s) deleted"
                + (f", including {', '.join(d['important_deleted'][:5])}"
                   if d["important_deleted"] else "")
                + ". Restore with:  mandgrid undo")
        return lines


def latest_snapshot(workspace) -> Path | None:
    store = Path(workspace).resolve() / ".mandgrid" / "snapshots"
    try:
        snaps = sorted(p for p in store.iterdir()
                       if (p / "diff.json").exists())
    except OSError:
        return None
    return snaps[-1] if snaps else None


def undo(workspace, snapshot_dir=None, *, force=False) -> dict:
    """Restore the recorded diff of one snapshot.

    Returns {restored, removed, skipped, unrestorable} path lists.
    Files whose current hash differs from the recorded post-run
    hash (edited after the session) are skipped unless force."""
    workspace = Path(workspace).resolve()
    snap = Path(snapshot_dir) if snapshot_dir else \
        latest_snapshot(workspace)
    if snap is None or not (snap / "manifest.json").exists():
        raise FileNotFoundError(
            "no mandgrid snapshot with a recorded diff; "
            "run `mandgrid run -- <cmd>` first")
    manifest = json.loads((snap / "manifest.json").read_text())
    diff = json.loads((snap / "diff.json").read_text()) \
        if (snap / "diff.json").exists() else {}
    before = manifest.get("files", {})
    post = diff.get("post_hashes", {})
    restored, removed, skipped, unrestorable = [], [], [], []

    def safe_target(rel):
        target = (workspace / rel).resolve() \
            if not (workspace / rel).is_symlink() \
            else workspace / rel
        if workspace not in target.parents and target != workspace:
            return None
        if rel.split("/")[0] in SKIP_DIRS:
            return None
        return workspace / rel

    for rel in diff.get("added", []):
        target = safe_target(rel)
        if target is None or not target.exists() \
                and not target.is_symlink():
            continue
        if not force and post.get(rel) and target.is_file() \
                and not target.is_symlink() \
                and _hash(target) != post[rel]:
            skipped.append(rel)
            continue
        target.unlink()
        removed.append(rel)
    for rel in diff.get("modified", []) + diff.get("deleted", []):
        entry = before.get(rel, {})
        target = safe_target(rel)
        if target is None:
            continue
        if "skipped" in entry:
            unrestorable.append(rel)
            continue
        if rel in diff.get("modified", []) and not force \
                and post.get(rel) and target.is_file() \
                and not target.is_symlink() \
                and _hash(target) != post[rel]:
            skipped.append(rel)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.is_symlink() or target.exists():
            target.unlink()
        if "symlink" in entry:
            os.symlink(entry["symlink"], target)
        else:
            shutil.copy2(snap / "files" / rel, target)
        restored.append(rel)
    return {"snapshot_id": manifest.get("id"),
            "restored": restored, "removed": removed,
            "skipped": skipped, "unrestorable": unrestorable}
