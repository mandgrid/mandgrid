"""Egress proxy: the only way out of the sandbox.

Shell execution has no network (net namespace / Landlock TCP deny).
HTTP tool calls therefore go through this host-side proxy, which
enforces, in order: secret-label sink check, exact-host allowlist from
the mandate, then (optionally) a real fetch. The default transport is
simulated so demos/tests never touch the network; pass
``live=True`` for real urllib fetches to allowlisted hosts only.

Live mode hardening:
- Redirects are never followed. A 3xx from an allowlisted host could
  otherwise bounce the request (and body) to a non-allowlisted or
  internal target; the caller sees the 3xx as an error instead.
- The allowlisted hostname is resolved and every resulting address
  must be a public IP. This blocks DNS names that resolve to
  loopback/private/link-local (incl. cloud metadata 169.254.169.254)
  addresses even when the name itself is allowlisted.
- Residual TOCTOU: urllib resolves the name again when connecting, so
  a rebinding attacker controlling DNS with a near-zero TTL could
  still swap the address between check and connect. Fully closing
  this requires connecting to the validated IP directly (with Host /
  TLS SNI pinned to the hostname); that is hosted-runtime work and is
  a known remaining gap of the local proxy.
"""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse

from .kernel import CapabilityDenied, LabeledValue, TaintViolation, wrap

# urllib.request is imported lazily: importing it pulls in
# http.client/ssl, and build_opener() loads the system CA bundle
# (~28ms on the dev VM). That cost was paid on *every* Session even
# though the default transport is simulated and never touches it.

_no_redirect_cls = None


def _no_redirect_class():
    global _no_redirect_cls
    if _no_redirect_cls is None:
        import urllib.request

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            """Refuse every redirect: returning None makes urllib
            raise HTTPError for the 3xx instead of following it."""

            def redirect_request(self, req, fp, code, msg, headers,
                                 newurl):
                return None

        _no_redirect_cls = _NoRedirect
    return _no_redirect_cls


def __getattr__(name):  # PEP 562 lazy compat export
    if name == "_NoRedirect":
        return _no_redirect_class()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def assert_public_host(host: str) -> None:
    """Raise CapabilityDenied unless `host` resolves only to public IPs."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise CapabilityDenied(f"cannot resolve host '{host}': {e}")
    if not infos:
        raise CapabilityDenied(f"cannot resolve host '{host}'")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise CapabilityDenied(
                f"host '{host}' resolves to non-public address {ip}")


class EgressProxy:
    def __init__(self, caps, *, live: bool = False, timeout: float = 10):
        self.caps = caps
        self.live = live
        self.timeout = timeout
        self.__opener = None

    @property
    def _opener(self):
        if self.__opener is None:
            import urllib.request
            self.__opener = urllib.request.build_opener(
                _no_redirect_class()())
        return self.__opener

    @_opener.setter
    def _opener(self, value):
        self.__opener = value

    def check(self, url: str, data=None) -> str:
        """Return the host if egress is permitted, else raise."""
        if data is not None and wrap(data).is_secret:
            raise TaintViolation(
                "secret-labeled data cannot flow to an external sink")
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise CapabilityDenied(f"only http(s) URLs with a host: {url}")
        host = parsed.hostname.lower()
        if host not in self.caps.hosts:
            raise CapabilityDenied(f"host '{host}' is not in the mandate")
        return host

    def transport(self, method: str, url: str, body: str | None) -> str:
        """Executor-compatible transport. Host/taint already checked by
        the executor; re-checked here as defence in depth."""
        host = self.check(url, body)
        if not self.live:
            return f"[{method} {url} -> 200, {len(body or '')} bytes sent]"
        assert_public_host(host)
        import urllib.error
        import urllib.request
        req = urllib.request.Request(
            url, method=method,
            data=body.encode() if body is not None else None)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return resp.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            if 300 <= e.code < 400:
                raise CapabilityDenied(
                    f"redirect from '{host}' refused "
                    f"(HTTP {e.code} to {e.headers.get('Location')!r})")
            raise

    def fetch(self, url: str) -> LabeledValue:
        host = self.check(url)
        return LabeledValue(self.transport("GET", url, None),
                            frozenset({f"remote:{host}"}))
