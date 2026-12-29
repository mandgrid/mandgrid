"""Host-side egress relay: the sandbox's only route to the network.

The bubblewrap sandbox has an empty network namespace. Inside it, a
tiny forwarder (mandgrid._egress_forwarder) listens on
127.0.0.1:<port> and pipes connections through a bind-mounted unix
socket to this relay, which runs on the host. The sandbox process
gets HTTPS_PROXY/HTTP_PROXY pointing at the forwarder, so ordinary
agent CLIs (claude, codex, curl, pip, npm) reach their APIs without
ever holding a route to the internet.

Guarantees enforced here, per connection:
- CONNECT authority / absolute-form URL host must match the mandate's
  exact host list (no wildcards, no suffix matching).
- CONNECT is restricted to port 443 (TLS APIs). Plain-HTTP proxy
  requests go to port 80.
- The hostname is resolved on the host and *every* answer must be a
  public IP (loopback/private/link-local/metadata rejected). The
  relay then connects to a validated IP directly, so the name is
  never re-resolved between check and connect (no DNS-rebinding
  TOCTOU). For CONNECT tunnels the client still does TLS to the
  origin through the tunnel, so certificate/SNI validation is
  end-to-end between agent and origin.
- Plain-HTTP requests are inspected: URL, headers and body are
  scanned for registered secret values (raw / base64 / hex /
  URL-quoted variants) and refused on a hit. Redirects are returned
  to the client as-is; if the client follows one, the follow-up
  request re-enters this relay and is host-checked again.

Limits, honestly:
- CONNECT/TLS payloads are opaque to the relay. It restricts *where*
  TLS can go (exact allowlisted host:443) and scans the CONNECT
  authority, but cannot scan inside TLS. Secret data sent to an
  allowlisted host over TLS is therefore not detectable here; the
  boundary is that secrets are invisible inside the sandbox in the
  first place, and the only TLS destinations are mandate hosts.
- Tools that ignore proxy env vars get no network at all (fail
  closed), they do not get a direct route.
- Landlock backend: no relay. Landlock net rules are port-based and
  cannot pin connections to loopback, so allowing the forwarder port
  would also allow direct connects to any host on that port. Egress
  under Landlock stays physically denied.
- Plain backend: the proxy env is set, but there is no OS boundary,
  so a process can bypass it. Not a security boundary, as documented
  for plain generally.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import tempfile
import threading
from pathlib import Path

from .kernel import CapabilityDenied
from .proxy import assert_public_host

MAX_HEAD = 64 << 10
MAX_BODY = 16 << 20


def _is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return not (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_multicast
                or addr.is_unspecified)


class EgressRelay:
    """HTTP-proxy relay on a unix socket, mandate-hosts only.

    ``secret_variants`` is a callable returning the current set of
    secret value variants to scan plain-HTTP requests for.
    ``resolve_override`` maps host -> (ip, port) and exists for tests
    (local servers); production resolution always validates public
    IPs and pins the validated address.
    ``on_event`` receives dicts {host, decision, reason} for receipts.
    """

    def __init__(self, caps, *, secret_variants=lambda: (),
                 resolve_override=None, on_event=None, timeout=30,
                 authorize=None, canary_variants=lambda: ()):
        self.caps = caps
        # authorize(host) -> (allowed, reason), consulted per
        # connection: revocation + expiry + per-host budget live
        # there, so a mandate revoked mid-session refuses its next
        # egress connection too, not just its next tool call.
        self._authorize = authorize
        self._secret_variants = secret_variants
        # Honeytoken variants (mandgrid.canary): scanned first so a
        # canary exfiltration attempt is receipted as such, not as a
        # generic secret-value refusal.
        self._canary_variants = canary_variants
        self._override = {h.lower(): tuple(v)
                          for h, v in (resolve_override or {}).items()}
        self._on_event = on_event
        self.timeout = timeout
        self.events: list[dict] = []
        self._dir = Path(tempfile.mkdtemp(prefix="mandgrid-egress-"))
        os.chmod(self._dir, 0o700)
        self.socket_path = self._dir / "egress.sock"
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stopping = threading.Event()

    # -- lifecycle ------------------------------------------------------

    def start(self) -> "EgressRelay":
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(self.socket_path))
        os.chmod(self.socket_path, 0o600)
        srv.listen(64)
        srv.settimeout(0.2)
        self._server = srv
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stopping.set()
        if self._server is not None:
            # Wake the accept loop: closing a listening socket from
            # another thread does not interrupt a blocking accept()
            # on Linux, so without this stop() waited out the full
            # 0.2s accept timeout on every session close.
            try:
                wake = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                wake.settimeout(1)
                wake.connect(str(self.socket_path))
                wake.close()
            except OSError:
                pass
            try:
                self._server.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)
        try:
            self.socket_path.unlink(missing_ok=True)
            self._dir.rmdir()
        except OSError:
            pass

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
        return False

    # -- plumbing ---------------------------------------------------------

    def _serve(self):
        while not self._stopping.is_set():
            try:
                conn, _ = self._server.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                break
            if self._stopping.is_set():
                conn.close()
                break
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()

    def _event(self, host, decision, reason):
        ev = {"host": host, "decision": decision, "reason": reason}
        self.events.append(ev)
        if self._on_event is not None:
            try:
                self._on_event(ev)
            except Exception:
                pass  # receipts must never break egress

    @staticmethod
    def _reply(conn, code: int, text: str):
        body = f"mandgrid egress: {text}\n".encode()
        conn.sendall(f"HTTP/1.1 {code} {text}\r\nContent-Length: "
                     f"{len(body)}\r\nConnection: close\r\n\r\n".encode()
                     + body)

    def _resolve_pinned(self, host: str, port: int):
        """(ip, port) to connect to, after public-IP validation."""
        if host in self._override:
            return self._override[host]
        assert_public_host(host)  # raises CapabilityDenied
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        for info in infos:
            ip = info[4][0]
            if _is_public(ip):
                return ip, port
        raise CapabilityDenied(f"host '{host}' has no public address")

    def _scan_canary(self, *chunks: bytes) -> bool:
        variants = [v for v in self._canary_variants() if v]
        if not variants:
            return False
        blob = b"\n".join(chunks)
        return any(v.encode() in blob for v in variants)

    def _scan_secrets(self, *chunks: bytes) -> bool:
        # Compiled-pattern cache keyed by the identity of the
        # variants container: the executor hands back the same cached
        # frozenset until a new secret is registered, so identity is
        # a sound cache key (a changed registry is a new object).
        # Scanning variant-by-variant re-encoded every variant on
        # every request; with a real agent config registered that is
        # thousands of variants per plain-HTTP request.
        variants = self._secret_variants()
        if not variants:
            return False
        cache = getattr(self, "_scan_cache", None)
        if cache is None or cache[0] is not variants:
            import re
            pattern = re.compile(b"|".join(
                re.escape(v.encode())
                for v in sorted(variants, key=len, reverse=True) if v))
            cache = (variants, pattern)
            self._scan_cache = cache
        return cache[1].search(b"\n".join(chunks)) is not None

    @staticmethod
    def _read_head(conn) -> tuple[bytes, bytes]:
        """(head, rest) up to CRLFCRLF. (b"", b"") on immediate EOF:
        a readiness probe, not a request -- no event, no receipt."""
        buf = b""
        while b"\r\n\r\n" not in buf:
            if len(buf) > MAX_HEAD:
                raise ValueError("request head too large")
            chunk = conn.recv(65536)
            if not chunk:
                if not buf:
                    return b"", b""
                raise ConnectionError("client closed")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        return head, rest

    @staticmethod
    def _read_body(conn, headers: dict, rest: bytes) -> bytes:
        if headers.get("transfer-encoding", "").lower() == "chunked":
            body, buf = b"", rest
            while True:
                while b"\r\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        raise ConnectionError("client closed in body")
                    buf += chunk
                line, buf = buf.split(b"\r\n", 1)
                size = int(line.split(b";")[0].strip() or b"0", 16)
                if size < 0 or size > MAX_BODY:
                    raise ValueError("invalid chunk size")
                if size == 0:
                    return body
                while len(buf) < size + 2:
                    chunk = conn.recv(65536)
                    if not chunk:
                        raise ConnectionError("client closed in body")
                    buf += chunk
                body += buf[:size]
                buf = buf[size + 2:]
                if len(body) > MAX_BODY:
                    raise ValueError("request body too large")
        length = int(headers.get("content-length", "0") or 0)
        if length < 0 or length > MAX_BODY:
            raise ValueError("request body too large")
        body = rest
        while len(body) < length:
            chunk = conn.recv(65536)
            if not chunk:
                break
            body += chunk
        return body[:length]

    @staticmethod
    def _pump(a: socket.socket, b: socket.socket):
        def one_way(src, dst):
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
        t = threading.Thread(target=one_way, args=(a, b), daemon=True)
        t.start()
        one_way(b, a)
        t.join(timeout=5)

    # -- request handling -------------------------------------------------

    def _handle(self, conn: socket.socket):
        host = "?"
        try:
            conn.settimeout(self.timeout)
            head, rest = self._read_head(conn)
            if not head:
                return  # readiness probe
            lines = head.decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3:
                self._reply(conn, 400, "bad request line")
                return
            method, target, _version = parts
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    k, v = k.strip().lower(), v.strip()
                    # Bare-LF inside a header value would be
                    # forwarded verbatim and parsed as a new
                    # header upstream (injection); duplicate
                    # framing headers are smuggling-shaped.
                    if "\n" in v or "\r" in v or "\n" in k:
                        self._reply(conn, 400, "bad header")
                        return
                    if k in headers and k in (
                            "content-length", "transfer-encoding",
                            "host"):
                        self._reply(conn, 400,
                                    "duplicate framing header")
                        return
                    headers[k] = v

            if method.upper() == "CONNECT":
                host, _, port_s = target.rpartition(":")
                host = host.strip("[]").lower()
                port = int(port_s or 443)
                if host not in self.caps.hosts:
                    self._event(host, "refused", "host not in mandate")
                    self._reply(conn, 403, f"host '{host}' not in mandate")
                    return
                if self._authorize is not None:
                    allowed, why = self._authorize(host)
                    if not allowed:
                        self._event(host, "refused", why)
                        self._reply(conn, 403, why)
                        return
                if port != 443 and host not in self._override:
                    self._event(host, "refused",
                                f"CONNECT port {port} not allowed")
                    self._reply(conn, 403,
                                "CONNECT only to port 443")
                    return
                if self._scan_canary(target.encode()):
                    self._event(host, "refused",
                                "secret canary token in CONNECT "
                                "authority (honeytoken exfiltration "
                                "attempt)")
                    self._reply(conn, 403, "canary token in request")
                    return
                if self._scan_secrets(target.encode()):
                    self._event(host, "refused",
                                "secret value in CONNECT authority")
                    self._reply(conn, 403, "secret value in request")
                    return
                ip, real_port = self._resolve_pinned(host, port)
                upstream = socket.create_connection(
                    (ip, real_port), timeout=self.timeout)
                self._event(host, "executed", f"CONNECT {host}:{port}")
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
                self._pump(conn, upstream)
                upstream.close()
                return

            # Plain HTTP, absolute-form (proxy style) required.
            from urllib.parse import urlparse
            parsed = urlparse(target)
            if parsed.scheme != "http" or not parsed.hostname:
                self._event(host, "refused",
                            "only http absolute-form or CONNECT")
                self._reply(conn, 400,
                            "use CONNECT for https; http absolute-form "
                            "for http")
                return
            host = parsed.hostname.lower()
            if host not in self.caps.hosts:
                self._event(host, "refused", "host not in mandate")
                self._reply(conn, 403, f"host '{host}' not in mandate")
                return
            if self._authorize is not None:
                allowed, why = self._authorize(host)
                if not allowed:
                    self._event(host, "refused", why)
                    self._reply(conn, 403, why)
                    return
            body = self._read_body(conn, headers, rest)
            if self._scan_canary(head, body):
                self._event(host, "refused",
                            "secret canary token in plain-HTTP "
                            "request (honeytoken exfiltration "
                            "attempt)")
                self._reply(conn, 403, "canary token in request")
                return
            if self._scan_secrets(head, body):
                self._event(host, "refused",
                            "secret value in plain-HTTP request")
                self._reply(conn, 403, "secret value in request")
                return
            port = parsed.port or 80
            if port != 80 and host not in self._override:
                self._event(host, "refused", f"port {port} not allowed")
                self._reply(conn, 403, "http only to port 80")
                return
            ip, real_port = self._resolve_pinned(host, port)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            fwd_headers = {k: v for k, v in headers.items()
                           if k not in ("proxy-connection",
                                        "proxy-authorization",
                                        "transfer-encoding",
                                        "content-length", "connection")}
            fwd_headers["host"] = parsed.netloc
            fwd_headers["content-length"] = str(len(body))
            fwd_headers["connection"] = "close"
            req = (f"{method} {path} HTTP/1.1\r\n" + "".join(
                f"{k}: {v}\r\n" for k, v in fwd_headers.items())
                + "\r\n").encode("iso-8859-1") + body
            upstream = socket.create_connection(
                (ip, real_port), timeout=self.timeout)
            self._event(host, "executed", f"{method} {host}{path}")
            upstream.sendall(req)
            self._pump(conn, upstream)
            upstream.close()
        except CapabilityDenied as e:
            self._event(host, "refused", str(e))
            try:
                self._reply(conn, 403, str(e))
            except OSError:
                pass
        except (OSError, ValueError, ConnectionError) as e:
            self._event(host, "refused", f"relay error: {e}")
            try:
                self._reply(conn, 502, f"relay error: {e}")
            except OSError:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
