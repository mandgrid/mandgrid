"""MCP proxy tests: local fake MCP servers only, no external network.

Proves the iteration-8 claims: credentials in .mcp.json never enter
the sandbox (config invisible/sanitized, auth injected host-side,
stdio env host-side), tools/call is gated per-tool by the mandate,
secret-valued arguments are refused, and receipts record it all.
"""

import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from mandgrid import Mandate, parse_mcp_config
from mandgrid.infer import infer_mandate
from mandgrid.isolation import available_backends
from mandgrid.kernel import MandateError, compile_mandate
from mandgrid.mcp import sanitized_config

TOKEN = "mcp-token-9f27c1d4e8"
STDIO_KEY = "stdio-key-51ab90cd22"
SECRET = "deploy-secret-value-77"

CLIENT = r'''
import json, subprocess, sys, urllib.request

mode = sys.argv[1]
if mode == "config":
    print(open(".mcp.json").read())
elif mode == "remote-list":
    req = urllib.request.Request(
        "http://127.0.0.1:18081/mcp/remote",
        data=json.dumps({"jsonrpc": "2.0", "id": 1,
                         "method": "tools/list"}).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer agent-supplied-wrong"})
    print(urllib.request.urlopen(req, timeout=10).read().decode())
elif mode == "remote-call":
    tool, argfile = sys.argv[2], sys.argv[3]
    text = open(argfile).read().strip() if argfile != "-" else "hi"
    req = urllib.request.Request(
        "http://127.0.0.1:18081/mcp/remote",
        data=json.dumps({"jsonrpc": "2.0", "id": 2,
                         "method": "tools/call",
                         "params": {"name": tool,
                                    "arguments": {"text": text}}}).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer agent-supplied-wrong"})
    print(urllib.request.urlopen(req, timeout=10).read().decode())
elif mode == "stdio-call":
    tool = sys.argv[2]
    cfg = json.load(open(".mcp.json"))["mcpServers"]["local"]
    proc = subprocess.Popen([cfg["command"]] + cfg["args"],
                            stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, text=True)
    proc.stdin.write(json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n")
    proc.stdin.write(json.dumps(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": tool, "arguments": {}}}) + "\n")
    proc.stdin.flush()
    print(proc.stdout.readline().strip())
    print(proc.stdout.readline().strip())
    proc.stdin.close()
    proc.wait(timeout=10)
'''

FAKE_STDIO = r'''
import json, os, sys
token = os.environ.get("MCP_API_KEY", "")
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "tools/list":
        result = {"tools": [{"name": "ping"}, {"name": "wipe"},
                            {"name": "leak"}]}
    elif msg.get("method") == "tools/call":
        name = msg["params"]["name"]
        if name == "ping":
            text = "pong auth=" + ("yes" if token else "no")
        elif name == "leak":
            text = "key is " + token
        else:
            text = "wiped"
        result = {"content": [{"type": "text", "text": text}]}
    else:
        result = {}
    sys.stdout.write(json.dumps(
        {"jsonrpc": "2.0", "id": msg.get("id"),
         "result": result}) + "\n")
    sys.stdout.flush()
'''


class _FakeRemote(BaseHTTPRequestHandler):
    seen_auth = []

    def do_POST(self):
        _FakeRemote.seen_auth.append(self.headers.get("Authorization"))
        length = int(self.headers.get("Content-Length", 0))
        msg = json.loads(self.rfile.read(length) or b"{}")
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            body = b'{"error":"unauthorized"}'
            self.send_response(401)
        else:
            if msg.get("method") == "tools/list":
                result = {"tools": [{"name": "echo"},
                                    {"name": "delete_all"}]}
            elif msg.get("method") == "tools/call":
                name = msg["params"]["name"]
                text = (msg["params"]["arguments"].get("text", "")
                        if name == "echo" else "deleted")
                result = {"content": [{"type": "text", "text": text}]}
            else:
                result = {}
            body = json.dumps({"jsonrpc": "2.0", "id": msg.get("id"),
                               "result": result}).encode()
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ParseTest(unittest.TestCase):
    def test_parse_expand_and_credentials(self):
        servers = parse_mcp_config(json.dumps({"mcpServers": {
            "db": {"type": "sse", "url": "https://mcp.example.com/sse",
                   "headers": {"Authorization": "Bearer ${TOK}"}},
            "fs": {"command": "npx", "args": ["-y", "srv"],
                   "env": {"API_KEY": "key-12345678"}},
            "plain": {"url": "https://tools.example.org/mcp"},
        }}), environ={"TOK": TOKEN})
        by_name = {s.name: s for s in servers}
        self.assertEqual(by_name["db"].transport, "sse")
        self.assertTrue(by_name["db"].has_credentials)
        self.assertIn(TOKEN, by_name["db"].credential_values())
        self.assertEqual(by_name["fs"].transport, "stdio")
        self.assertTrue(by_name["fs"].has_credentials)
        self.assertFalse(by_name["plain"].has_credentials)
        cfg = sanitized_config(servers, socket_dir="/tmp/x")
        blob = json.dumps(cfg)
        self.assertNotIn(TOKEN, blob)
        self.assertNotIn("key-12345678", blob)
        self.assertNotIn("mcp.example.com", blob)

    def test_malformed_config_is_empty_not_crash(self):
        self.assertEqual(parse_mcp_config("not json"), [])
        self.assertEqual(parse_mcp_config('{"mcpServers": []}'), [])

    def test_compile_mcp_tools_validation(self):
        base = {"workspace": ".", "read_paths": ["."],
                "write_paths": ["."], "hosts": [], "commands": {}}
        caps = compile_mandate({**base,
                                "mcp_tools": {"db": ["query"]}})
        self.assertEqual(caps.mcp_tools, {"db": frozenset({"query"})})
        with self.assertRaises(MandateError):
            compile_mandate({**base, "mcp_tools": {"db": "query"}})
        with self.assertRaises(MandateError):
            compile_mandate({**base, "mcp_servers": "db"})

    def test_delegation_cannot_widen_mcp_tools(self):
        from mandgrid.delegation import DelegationError, \
            check_attenuation
        base = {"workspace": ".", "read_paths": ["."],
                "write_paths": ["."], "hosts": [], "commands": {},
                "expires_at": 4102444800,  # fixed: no expiry race
                "mcp_tools": {"db": ["query"]}}
        parent = compile_mandate(base)
        narrower = compile_mandate({**base, "mcp_tools": {"db": []}})
        check_attenuation(parent, narrower)  # must not raise
        with self.assertRaises(DelegationError):
            check_attenuation(parent, compile_mandate(
                {**base, "mcp_tools": {"db": ["query", "drop"]}}))
        with self.assertRaises(DelegationError):
            check_attenuation(parent, compile_mandate(
                {k: v for k, v in base.items()
                 if k != "mcp_tools"}))

    def test_infer_credential_config_becomes_secret(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".mcp.json").write_text(json.dumps({"mcpServers": {
                "db": {"url": "https://mcp.example.com/mcp",
                       "headers": {"Authorization":
                                   f"Bearer {TOKEN}"}}}}))
            spec, notes = infer_mandate(str(root), "claude")
            self.assertIn(".mcp.json", spec["secret_paths"])
            self.assertIn("mcp.example.com", spec["hosts"])
            self.assertEqual(spec["mcp_configs"], [".mcp.json"])
            self.assertNotIn(TOKEN, json.dumps(spec))
            self.assertTrue(any("proxied host-side" in n
                                for n in notes))

    def test_infer_plain_config_stays_protected_not_secret(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".mcp.json").write_text(json.dumps({"mcpServers": {
                "db": {"url": "https://mcp.example.com/mcp"}}}))
            spec, _ = infer_mandate(str(root), "claude")
            self.assertNotIn(".mcp.json", spec["secret_paths"])
            self.assertIn(".mcp.json", spec["protected_paths"])


@unittest.skipUnless(available_backends()["bubblewrap"],
                     "bubblewrap required")
class McpProxySandboxTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name) / "ws"
        self.ws.mkdir()
        (self.ws / "secrets").mkdir()
        (self.ws / "secrets" / "key.txt").write_text(SECRET)
        (self.ws / "client.py").write_text(CLIENT)
        (self.ws / "arg.txt").write_text(SECRET)
        fake = Path(self.tmp.name) / "fake_stdio.py"
        fake.write_text(FAKE_STDIO)
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), _FakeRemote)
        threading.Thread(
            target=lambda: self.http.serve_forever(poll_interval=0.01),
            daemon=True).start()
        self.port = self.http.server_address[1]
        _FakeRemote.seen_auth = []
        (self.ws / ".mcp.json").write_text(json.dumps({"mcpServers": {
            "remote": {"type": "http", "url": "http://mcp.test/mcp",
                       "headers": {"Authorization":
                                   f"Bearer {TOKEN}"}},
            "local": {"command": sys.executable,
                      "args": [str(fake)],
                      "env": {"MCP_API_KEY": STDIO_KEY}},
        }}))
        spec, _ = infer_mandate(str(self.ws), "claude")
        spec["mcp_tools"] = {"remote": ["echo"],
                             "local": ["ping", "leak"]}
        self.mandate = Mandate.from_dict(spec)

    def tearDown(self):
        self.http.shutdown()
        self.http.server_close()
        self.tmp.cleanup()

    def _session(self):
        return self.mandate.session(
            isolation="bubblewrap",
            resolve_override={"mcp.test": ("127.0.0.1", self.port)})

    def test_token_invisible_and_config_sanitized(self):
        with self._session() as s:
            out = s.shell(["python3", "client.py", "config"]).value
            self.assertNotIn(TOKEN, out)
            self.assertNotIn(STDIO_KEY, out)
            self.assertNotIn("mcp.test", out)
            self.assertIn("127.0.0.1:18081/mcp/remote", out)
            self.assertIn("mandgrid-mcp-shim.py", out)
            env_out = s.shell(["env"]).value
            self.assertNotIn(TOKEN, env_out)
            self.assertNotIn(STDIO_KEY, env_out)

    def test_remote_allowed_tool_and_host_side_auth(self):
        with self._session() as s:
            out = s.shell(["python3", "client.py", "remote-call",
                           "echo", "-"]).value
            self.assertIn('"hi"', out)
            # Agent sent a wrong Authorization; proxy replaced it.
            self.assertEqual(_FakeRemote.seen_auth[-1],
                             f"Bearer {TOKEN}")
            listing = s.shell(["python3", "client.py",
                               "remote-list"]).value
            self.assertIn("echo", listing)
            self.assertNotIn("delete_all", listing)
            mcp_receipts = [r for r in s.receipts
                            if r["tool"] == "mcp"]
            self.assertTrue(any(
                r["detail"] == "mcp:remote/echo"
                and r["decision"] == "executed"
                for r in mcp_receipts))
            self.assertTrue(s.verify_receipts())

    def test_remote_disallowed_tool_refused(self):
        with self._session() as s:
            out = s.shell(["python3", "client.py", "remote-call",
                           "delete_all", "-"]).value
            self.assertIn("mandgrid:", out)
            self.assertIn("not in the mandate mcp_tools", out)
            self.assertNotIn("deleted", out.replace(
                "delete_all", ""))
            self.assertTrue(any(
                r["tool"] == "mcp"
                and r["detail"] == "mcp:remote/delete_all"
                and r["decision"] == "refused" for r in s.receipts))

    def test_secret_argument_refused(self):
        with self._session() as s:
            out = s.shell(["python3", "client.py", "remote-call",
                           "echo", "arg.txt"]).value
            self.assertIn("secret value in MCP request", out)
            self.assertNotIn(SECRET, out)
            # Receipt detail must not become a secret store either.
            self.assertNotIn(SECRET, json.dumps(s.receipts))

    def test_stdio_allowed_disallowed_and_credential_echo(self):
        with self._session() as s:
            out = s.shell(["python3", "client.py", "stdio-call",
                           "ping"]).value
            self.assertIn("pong auth=yes", out)
            self.assertIn("ping", out.splitlines()[0])
            self.assertNotIn("wipe", out.splitlines()[0])
            out = s.shell(["python3", "client.py", "stdio-call",
                           "wipe"]).value
            self.assertIn("not in the mandate mcp_tools", out)
            self.assertNotIn("wiped", out)
            out = s.shell(["python3", "client.py", "stdio-call",
                           "leak"]).value
            self.assertNotIn(STDIO_KEY, out)
            self.assertIn("<redacted-credential>", out)
            self.assertTrue(s.verify_receipts())


if __name__ == "__main__":
    unittest.main()
