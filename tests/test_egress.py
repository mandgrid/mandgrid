"""Egress relay tests: local servers only, no external network."""

import base64
import os
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from mandgrid import Mandate
from mandgrid.egress import EgressRelay
from mandgrid.isolation import available_backends
from mandgrid.kernel import compile_mandate

SECRET = "sk-test-secret-value-123456"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"hello-from-allowed"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        body = b"posted"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _echo_server():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            def echo(c=conn):
                try:
                    while True:
                        data = c.recv(65536)
                        if not data:
                            break
                        c.sendall(b"echo:" + data)
                except OSError:
                    pass
                c.close()
            threading.Thread(target=echo, daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return srv, srv.getsockname()[1]


class RelayUnitTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        ws = Path(self.tmp.name)
        (ws / "secrets").mkdir()
        (ws / "secrets" / "key.txt").write_text(SECRET)
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=lambda: self.http.serve_forever(poll_interval=0.01),
                         daemon=True).start()
        self.http_port = self.http.server_address[1]
        self.echo, self.echo_port = _echo_server()
        caps = compile_mandate({
            "workspace": str(ws), "read_paths": ["."],
            "write_paths": ["."], "secret_paths": ["secrets"],
            "hosts": ["allowed.test", "localhost"],
            "commands": {"python3": {}, "curl": {}, "cat": {},
                         "sh": {}},
        })
        self.caps = caps
        variants = {SECRET,
                    base64.b64encode(SECRET.encode()).decode(),
                    SECRET.encode().hex()}
        self.relay = EgressRelay(
            caps, secret_variants=lambda: variants,
            resolve_override={
                "allowed.test": ("127.0.0.1", self.http_port),
            }).start()

    def tearDown(self):
        self.relay.stop()
        self.http.shutdown()
        self.echo.close()
        self.tmp.cleanup()

    def _raw(self, request: bytes) -> bytes:
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(5)
        conn.connect(str(self.relay.socket_path))
        conn.sendall(request)
        out = b""
        try:
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                out += chunk
        except socket.timeout:
            pass
        conn.close()
        return out

    def test_allowed_http_get(self):
        out = self._raw(b"GET http://allowed.test/hello HTTP/1.1\r\n"
                        b"Host: allowed.test\r\n\r\n")
        self.assertIn(b"200", out)
        self.assertIn(b"hello-from-allowed", out)

    def test_disallowed_host_refused(self):
        out = self._raw(b"GET http://evil.test/ HTTP/1.1\r\n"
                        b"Host: evil.test\r\n\r\n")
        self.assertIn(b"403", out)

    def test_private_ip_literal_refused(self):
        out = self._raw(
            f"GET http://127.0.0.1:{self.http_port}/ HTTP/1.1\r\n"
            f"Host: 127.0.0.1\r\n\r\n".encode())
        self.assertIn(b"403", out)

    def test_allowlisted_name_resolving_private_refused(self):
        # localhost is in the mandate but resolves to loopback:
        # DNS-rebinding / SSRF shape, must be refused without override.
        out = self._raw(b"GET http://localhost/ HTTP/1.1\r\n"
                        b"Host: localhost\r\n\r\n")
        self.assertIn(b"403", out)

    def test_secret_in_plain_http_body_refused(self):
        for payload in (SECRET,
                        base64.b64encode(SECRET.encode()).decode(),
                        SECRET.encode().hex()):
            body = f"data={payload}".encode()
            out = self._raw(
                b"POST http://allowed.test/x HTTP/1.1\r\n"
                b"Host: allowed.test\r\n"
                b"Content-Length: " + str(len(body)).encode() +
                b"\r\n\r\n" + body)
            self.assertIn(b"403", out, payload[:12])

    def test_connect_allowed_tunnels(self):
        relay = EgressRelay(
            self.caps,
            resolve_override={"allowed.test": ("127.0.0.1",
                                               self.echo_port)}).start()
        try:
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(5)
            conn.connect(str(relay.socket_path))
            conn.sendall(b"CONNECT allowed.test:443 HTTP/1.1\r\n"
                         b"Host: allowed.test:443\r\n\r\n")
            head = conn.recv(4096)
            self.assertIn(b"200", head)
            conn.sendall(b"ping")
            self.assertEqual(conn.recv(4096), b"echo:ping")
            conn.close()
        finally:
            relay.stop()

    def test_connect_disallowed_host_and_port(self):
        out = self._raw(b"CONNECT evil.test:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"403", out)
        # override present for allowed.test, so port check is skipped
        # in tests; use localhost (no override) for the port check
        out = self._raw(b"CONNECT localhost:22 HTTP/1.1\r\n\r\n")
        self.assertIn(b"403", out)


@unittest.skipUnless(available_backends().get("bubblewrap"),
                     "bubblewrap required")
class SandboxEgressTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name) / "ws"
        (self.ws / "secrets").mkdir(parents=True)
        (self.ws / "secrets" / "key.txt").write_text(SECRET)
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=lambda: self.http.serve_forever(poll_interval=0.01),
                         daemon=True).start()
        self.port = self.http.server_address[1]
        # fake agent home with config + auth token
        self.home = Path(self.tmp.name) / "home"
        (self.home / ".claude").mkdir(parents=True)
        (self.home / ".claude" / "credentials.json").write_text(
            '{"token": "agent-auth-token-abcdef"}')
        (self.home / ".claude" / "settings.json").write_text(
            '{"theme": "dark"}')

    def tearDown(self):
        self.http.shutdown()
        self.tmp.cleanup()

    def _mandate(self, **kw):
        return Mandate(workspace=str(self.ws), read=["."],
                       write=["."], secrets=["secrets"],
                       hosts=["allowed.test"],
                       commands=["python3", "curl", "cat", "sh"],
                       agent_config=[".claude"],
                       agent_home=str(self.home), **kw)

    def _session(self):
        return self._mandate().session(
            isolation="bubblewrap",
            resolve_override={"allowed.test": ("127.0.0.1", self.port)})

    def test_shell_reaches_allowed_host_via_proxy(self):
        with self._session() as s:
            out = s.shell(["curl", "-s", "http://allowed.test/hello"])
            self.assertIn("hello-from-allowed", out.value)
            egress = [r for r in s.receipts if r["tool"] == "egress"]
            self.assertTrue(any(r["decision"] == "executed"
                                for r in egress))
            self.assertTrue(s.verify_receipts())

    def test_shell_reaches_allowed_host_python_forwarder(self):
        # Machines without socat use the Python forwarder fallback;
        # it must reach allowed hosts and refuse others identically.
        import os
        from unittest import mock
        with mock.patch.dict(os.environ, {"MANDGRID_NO_SOCAT": "1"}):
            with self._session() as s:
                out = s.shell(["curl", "-s",
                               "http://allowed.test/hello"])
                self.assertIn("hello-from-allowed", out.value)
                out = s.shell(["curl", "-s", "-o", "out.txt", "-w",
                               "%{http_code}", "http://evil.test/"])
                self.assertIn("403", out.value)

    def test_shell_disallowed_host_blocked(self):
        with self._session() as s:
            out = s.shell(["curl", "-s", "-o", "out.txt", "-w",
                           "%{http_code}", "http://evil.test/"])
            self.assertIn("403", out.value)

    def test_shell_direct_socket_no_route(self):
        code = (
            "import socket\n"
            "try:\n"
            f"    socket.create_connection(('127.0.0.1', {self.port}),"
            " timeout=2)\n"
            "    print('CONNECTED')\n"
            "except OSError as e:\n"
            "    print('BLOCKED', type(e).__name__)\n")
        with self._session() as s:
            out = s.shell(["python3", "-c", code])
            self.assertIn("BLOCKED", out.value)
            self.assertNotIn("CONNECTED", out.value)

    def test_shell_secret_post_plain_http_blocked(self):
        # Secret is invisible in sandbox; even if the agent somehow
        # had the value, plain-HTTP relay scan refuses it.
        # Assemble the secret inside the sandbox so argv itself does
        # not contain it (kernel argv scan would refuse earlier);
        # the relay's plain-HTTP scan must be what blocks this.
        code = (
            "import urllib.request, urllib.error\n"
            "secret = 'sk-test-' + 'secret-value-123456'\n"
            "req = urllib.request.Request("
            "'http://allowed.test/x', data=('data=' + secret).encode())\n"
            "try:\n"
            "    print(urllib.request.urlopen(req, timeout=5).status)\n"
            "except urllib.error.HTTPError as e:\n"
            "    print(e.code)\n")
        with self._session() as s:
            out = s.shell(["python3", "-c", code])
            self.assertIn("403", out.value)

    def test_agent_config_copied_real_untouched_secret_invisible(self):
        with self._session() as s:
            out = s.shell(["sh", "-c",
                           "cat $HOME/.claude/credentials.json; "
                           "echo hacked > $HOME/.claude/settings.json; "
                           "cat secrets/key.txt"])
            self.assertIn("agent-auth-token-abcdef", out.value)
            # Canary overlay: a honeytoken is served (redacted in
            # stdout) and the attempt receipted; the real secret
            # is not in the sandbox.
            self.assertIn("<canary-token>", out.value)
            self.assertNotIn(SECRET, out.value)
            self.assertIn("secret_read",
                          [a["kind"] for a in s.canary_attempts])
        # real config untouched by sandbox writes
        self.assertEqual(
            (self.home / ".claude" / "settings.json").read_text(),
            '{"theme": "dark"}')


if __name__ == "__main__":
    unittest.main()
