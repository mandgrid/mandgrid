"""Reference (stub) MCP servers for profile verification.

Iteration 28 honesty note: no upstream MCP server was available
locally and none was fetched (no network acquisition, no real
credentials). These are Mandgrid-written reference implementations
of the *declared* tool surface of five auth-free stdio profiles
(filesystem / git / memory / sequential-thinking / time). Probing
them verifies the probe -> diff -> promote -> sign pipeline and
the transport behaviour; it does NOT verify the upstream servers.
Profiles promoted this way are `stub_verified`, never
`live_verified`, and their evidence says so.

Each server is a real, minimal implementation (filesystem ops are
confined to the allowed dir, git shells out to `git -C <repo>`,
memory persists a JSON graph), so tools/call behaviour -- not
just tools/list -- can be exercised under a mandate.

Run: python -m mandgrid.reference_mcp <name> [args...]
  filesystem <allowed_dir>
  git <repository>
  memory [memory_file]
  sequential-thinking
  time

Setting MANDGRID_REFERENCE_EXTRA_TOOL=<name> adds an undeclared
tool to tools/list; tests use it to prove diff/promotion refusal.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# Declared tool surface, mirroring profiles.py. Kept as data here
# (not imported from profiles) so a drift between the two is a
# real diff finding rather than a tautology at import time; the
# test suite asserts they currently agree.
TOOLS = {
    "filesystem": ["read_file", "read_multiple_files",
                   "list_directory", "search_files", "get_file_info",
                   "write_file", "edit_file", "create_directory",
                   "move_file", "directory_tree"],
    "git": ["git_status", "git_diff", "git_log", "git_show",
            "git_add", "git_commit", "git_create_branch",
            "git_checkout", "git_reset", "git_merge"],
    "memory": ["create_entities", "create_relations",
               "add_observations", "read_graph", "search_nodes",
               "delete_entities"],
    "sequential-thinking": ["sequentialthinking"],
    "time": ["get_current_time", "convert_time"],
}

PROFILE_IDS = {name: f"mcp/{name}" for name in TOOLS}


def _text(value) -> dict:
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True)
    return {"content": [{"type": "text", "text": value}],
            "isError": False}


def _error(message: str) -> dict:
    return {"content": [{"type": "text", "text": message}],
            "isError": True}


class FilesystemServer:
    def __init__(self, allowed_dir):
        self.root = Path(allowed_dir).resolve()

    def _resolve(self, path):
        p = (self.root / str(path)).resolve()
        if p != self.root and self.root not in p.parents:
            raise ValueError(f"path outside allowed dir: {path}")
        return p

    def call(self, tool, args):
        if tool == "read_file":
            return _text(self._resolve(args["path"]).read_text())
        if tool == "read_multiple_files":
            return _text({p: self._resolve(p).read_text()
                          for p in args["paths"]})
        if tool == "list_directory":
            p = self._resolve(args.get("path", "."))
            return _text(sorted(e.name for e in p.iterdir()))
        if tool == "search_files":
            pat = str(args["pattern"])
            return _text(sorted(
                str(p.relative_to(self.root))
                for p in self.root.rglob("*") if pat in p.name))
        if tool == "get_file_info":
            st = self._resolve(args["path"]).stat()
            return _text({"size": st.st_size,
                          "is_dir": self._resolve(
                              args["path"]).is_dir()})
        if tool == "write_file":
            p = self._resolve(args["path"])
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(str(args.get("content", "")))
            return _text("written")
        if tool == "edit_file":
            p = self._resolve(args["path"])
            text = p.read_text()
            for edit in args.get("edits", []):
                text = text.replace(str(edit["oldText"]),
                                    str(edit["newText"]), 1)
            p.write_text(text)
            return _text("edited")
        if tool == "create_directory":
            self._resolve(args["path"]).mkdir(parents=True,
                                               exist_ok=True)
            return _text("created")
        if tool == "move_file":
            src = self._resolve(args["source"])
            dst = self._resolve(args["destination"])
            dst.parent.mkdir(parents=True, exist_ok=True)
            src.rename(dst)
            return _text("moved")
        if tool == "directory_tree":
            p = self._resolve(args.get("path", "."))
            return _text(sorted(
                str(e.relative_to(self.root))
                for e in p.rglob("*")))
        raise ValueError(f"unknown tool {tool}")


class GitServer:
    def __init__(self, repo):
        self.repo = str(Path(repo).resolve())

    def _git(self, *argv):
        proc = subprocess.run(["git", "-C", self.repo, *argv],
                              capture_output=True, text=True,
                              timeout=10)
        if proc.returncode != 0:
            raise ValueError(proc.stderr.strip() or "git failed")
        return proc.stdout

    def call(self, tool, args):
        if tool == "git_status":
            return _text(self._git("status", "--porcelain"))
        if tool == "git_diff":
            return _text(self._git("diff"))
        if tool == "git_log":
            return _text(self._git(
                "log", f"-{int(args.get('max_count', 10))}",
                "--oneline"))
        if tool == "git_show":
            return _text(self._git("show", str(args["object"])))
        if tool == "git_add":
            return _text(self._git("add", "--",
                                   *[str(f) for f in args["files"]]))
        if tool == "git_commit":
            return _text(self._git("commit", "-m",
                                   str(args["message"])))
        if tool == "git_create_branch":
            return _text(self._git("branch", str(args["branch"])))
        if tool == "git_checkout":
            return _text(self._git("checkout", str(args["branch"])))
        if tool == "git_reset":
            return _text(self._git("reset", "--hard",
                                   str(args.get("commit", "HEAD"))))
        if tool == "git_merge":
            return _text(self._git("merge", str(args["branch"])))
        raise ValueError(f"unknown tool {tool}")


class MemoryServer:
    def __init__(self, path=None):
        self.path = Path(path or os.environ.get(
            "MEMORY_FILE_PATH", "memory.json"))
        self.graph = {"entities": [], "relations": []}
        if self.path.exists():
            try:
                self.graph = json.loads(self.path.read_text())
            except ValueError:
                pass

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.graph, sort_keys=True))

    def call(self, tool, args):
        if tool == "create_entities":
            self.graph["entities"].extend(args.get("entities", []))
            self._save()
            return _text(self.graph["entities"])
        if tool == "create_relations":
            self.graph["relations"].extend(args.get("relations", []))
            self._save()
            return _text(self.graph["relations"])
        if tool == "add_observations":
            for obs in args.get("observations", []):
                for ent in self.graph["entities"]:
                    if ent.get("name") == obs.get("entityName"):
                        ent.setdefault("observations", []).extend(
                            obs.get("contents", []))
            self._save()
            return _text("added")
        if tool == "read_graph":
            return _text(self.graph)
        if tool == "search_nodes":
            q = str(args.get("query", "")).lower()
            return _text([e for e in self.graph["entities"]
                          if q in json.dumps(e).lower()])
        if tool == "delete_entities":
            names = set(args.get("entityNames", []))
            self.graph["entities"] = [
                e for e in self.graph["entities"]
                if e.get("name") not in names]
            self._save()
            return _text("deleted")
        raise ValueError(f"unknown tool {tool}")


class SequentialThinkingServer:
    def __init__(self):
        self.thoughts = []

    def call(self, tool, args):
        if tool != "sequentialthinking":
            raise ValueError(f"unknown tool {tool}")
        self.thoughts.append(str(args.get("thought", "")))
        return _text({"thoughtNumber": len(self.thoughts),
                      "totalThoughts": args.get("totalThoughts"),
                      "nextThoughtNeeded":
                          bool(args.get("nextThoughtNeeded"))})


class TimeServer:
    def call(self, tool, args):
        if tool == "get_current_time":
            tz_name = str(args.get("timezone", "UTC"))
            from zoneinfo import ZoneInfo
            now = datetime.now(ZoneInfo(tz_name))
            return _text({"timezone": tz_name,
                          "datetime": now.isoformat()})
        if tool == "convert_time":
            from zoneinfo import ZoneInfo
            src = ZoneInfo(str(args["source_timezone"]))
            dst = ZoneInfo(str(args["target_timezone"]))
            dt = datetime.fromisoformat(str(args["time"]))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=src)
            return _text({"source": dt.isoformat(),
                          "target": dt.astimezone(dst).isoformat()})
        raise ValueError(f"unknown tool {tool}")


def make_server(name, args):
    if name == "filesystem":
        return FilesystemServer(args[0] if args else ".")
    if name == "git":
        return GitServer(args[0] if args else ".")
    if name == "memory":
        return MemoryServer(args[0] if args else None)
    if name == "sequential-thinking":
        return SequentialThinkingServer()
    if name == "time":
        return TimeServer()
    raise SystemExit(f"unknown reference server {name!r}; "
                     f"choose from {sorted(TOOLS)}")


def serve(name, args, stdin=None, stdout=None) -> int:
    server = make_server(name, args)
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    extra = os.environ.get("MANDGRID_REFERENCE_EXTRA_TOOL")
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        method = msg.get("method")
        if "id" not in msg:
            continue  # notification
        if method == "initialize":
            result = {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": f"mandgrid-reference-{name}",
                    "version": "0.1.0"},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            names = list(TOOLS[name])
            if extra:
                names.append(extra)
            result = {"tools": [
                {"name": t, "description": f"reference {t}",
                 "inputSchema": {"type": "object"}}
                for t in names]}
        elif method == "tools/call":
            params = msg.get("params") or {}
            try:
                result = server.call(params.get("name"),
                                     params.get("arguments") or {})
            except Exception as exc:  # tool errors are results
                result = _error(f"{type(exc).__name__}: {exc}")
        else:
            stdout.write(json.dumps({
                "jsonrpc": "2.0", "id": msg["id"],
                "error": {"code": -32601,
                          "message": f"method not found: {method}"},
            }) + "\n")
            stdout.flush()
            continue
        stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"],
                                 "result": result}) + "\n")
        stdout.flush()
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    return serve(argv[0], argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
