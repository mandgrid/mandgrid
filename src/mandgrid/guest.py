"""Guest-side agent for the VM backend (VM-2 preparation).

Design: ~/workspace/mandgrid-infra/platform/VM.md SS2.3/SS2.4/SS3.4.
The host compiles a mandate to a signed VM config (vm.py); this
module is what runs *inside* the guest:

  1. verify the signed config (digest + Ed25519, trusted host key
     pinned) -- an unsigned or tampered config boots nothing;
  2. mount the virtio-fs shares exactly as compiled (read-only
     where the mandate says read-only, nested mounts shallow-first
     so narrower rules win);
  3. provide HTTPS_PROXY/HTTP_PROXY on guest loopback, forwarding
     over vsock to the host-side egress relay (same relay, same
     mandate-host check / verified-IP connect / secret scan /
     receipts as the bubblewrap form). The guest has no NIC;
     vsock to the host relay and MCP proxy is its only way out;
  4. speak the control protocol over vsock: hello (config digest),
     receipt events host-ward, and the snapshot resume protocol.

Resume protocol (VM.md SS2.4, Lambda SnapStart lesson): a restored
guest has duplicated entropy state, a stale clock, and possibly a
revoked mandate. On a host resume notice the guest agent, *before
acking* (the ack is the gate: the host must not let the payload
run until it arrives), in order:

  a. reseeds entropy and regenerates session identity/nonces;
  b. corrects the clock from host time (refuses if skew is large
     and cannot be corrected -- expiry checks on a lying clock
     are worthless);
  c. rechecks revocation + mandate expiry with the host;
  d. emits a receipt event binding snapshot id + generation.

Any failure raises and no ack is sent: fail closed, the host kills
or keeps the VM paused. It never resumes on hope.

This module imports only ed25519 + stdlib so the guest image can
carry it without the whole product. Config verification mirrors
vm.sign_vm_config's envelope format; a cross-compat test pins the
two together. Nothing here has run in a real guest yet (no
/dev/kvm in the dev environment); transports are injectable so the
protocol logic is tested over unix sockets on the host.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import threading
import time
import uuid

from . import ed25519

SCHEMA = "mandgrid-vm/1"
HOST_CID = 2  # VMADDR_CID_HOST
VSOCK_EGRESS_PORT = 18080
VSOCK_MCP_PORT = 18081
VSOCK_CONTROL_PORT = 18082
MAX_CONTROL_LINE = 1 << 20
MAX_CLOCK_SKEW_SECONDS = 300.0


class GuestError(RuntimeError):
    """Guest boot/resume refusal. Always fail closed."""


# ---------------------------------------------------------------- config

def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True,
                      separators=(",", ":")).encode()


def config_digest(config: dict) -> str:
    body = {k: v for k, v in config.items() if k != "digest"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def verify_signed_config(envelope: dict,
                         trusted_pk: str | bytes | None = None
                         ) -> dict:
    """Verify a vm.sign_vm_config envelope; return the config.

    Raises GuestError on any mismatch -- the guest boots only a
    config the host actually signed."""
    try:
        config = envelope["config"]
        digest = envelope["digest"]
        signer_pk = envelope["signer_pk"]
        sig = bytes.fromhex(envelope["signature"])
    except (KeyError, TypeError, ValueError) as e:
        raise GuestError(f"malformed config envelope: {e}")
    if config.get("schema") != SCHEMA:
        raise GuestError(f"unknown config schema "
                         f"{config.get('schema')!r}")
    if config_digest(config) != digest or \
            config.get("digest") not in (None, digest):
        raise GuestError("config digest does not match contents")
    if trusted_pk is not None:
        trusted = trusted_pk.hex() if isinstance(trusted_pk, bytes) \
            else trusted_pk
        if trusted != signer_pk:
            raise GuestError("config signer is not the pinned "
                             "host key")
    if not ed25519.verify(
            bytes.fromhex(signer_pk),
            _canonical({"schema": SCHEMA, "digest": digest}), sig):
        raise GuestError("config signature verification failed")
    # Structural invariants the guest relies on, re-checked rather
    # than trusted: no NIC, shares are virtio-fs with guest paths.
    net = config.get("network") or {}
    if net.get("nic") is not None:
        raise GuestError("config grants a NIC; egress must be "
                         "vsock-relay only")
    for share in config.get("shares") or []:
        gp = share.get("guest_path") or ""
        tag = share.get("tag") or ""
        # A share mounted over / or a system dir, or a tag that
        # mount(8) parses as an option, turns a signed config
        # into a guest takeover primitive (red-team round 2).
        if share.get("transport") != "virtio-fs" or \
                not gp.startswith("/") or ".." in gp.split("/") \
                or gp.rstrip("/") in ("", "/etc", "/usr", "/bin",
                                      "/sbin", "/proc", "/sys",
                                      "/dev", "/boot", "/lib",
                                      "/lib64") \
                or not tag or tag.startswith("-") \
                or any(c.isspace() for c in tag):
            raise GuestError(f"bad share in config: {share!r}")
    return config


class GuestConfig:
    def __init__(self, config: dict):
        self.config = config
        self.digest = config["digest"]
        self.shares = list(config.get("shares") or [])
        vsock = (config.get("network") or {}).get("vsock") or {}
        self.egress_port = (vsock.get("egress") or {}).get(
            "port", VSOCK_EGRESS_PORT)
        self.mcp_port = (vsock.get("mcp") or {}).get(
            "port", VSOCK_MCP_PORT)
        self.control_port = (vsock.get("control") or {}).get(
            "port", VSOCK_CONTROL_PORT)
        self.expires_at = (config.get("resources") or {}).get(
            "expires_at")
        self.proxy_env = dict(
            ((vsock.get("egress") or {}).get("guest_proxy_env"))
            or {"HTTPS_PROXY":
                f"http://127.0.0.1:{self.egress_port}",
                "HTTP_PROXY":
                f"http://127.0.0.1:{self.egress_port}"})

    @classmethod
    def from_envelope(cls, envelope, trusted_pk=None):
        return cls(verify_signed_config(envelope, trusted_pk))


# ---------------------------------------------------------------- mounts

def mount_plan(gcfg: GuestConfig) -> list[dict]:
    """virtio-fs mounts, shallow guest paths first so a nested
    narrower share (e.g. protected read-only inside a write grant)
    mounts over its parent and wins."""
    plan = []
    seen = set()
    for share in sorted(
            gcfg.shares,
            key=lambda s: (s["guest_path"].count("/"),
                           s["guest_path"])):
        gp = share["guest_path"]
        if gp in seen:
            raise GuestError(f"duplicate share guest_path {gp}")
        seen.add(gp)
        opts = "ro" if share.get("readonly") else "rw"
        plan.append({
            "tag": share["tag"], "guest_path": gp,
            "readonly": bool(share.get("readonly")),
            "argv": ["mount", "-t", "virtiofs", "-o", opts,
                     share["tag"], gp],
        })
    return plan


def apply_mounts(plan: list[dict], runner=None,
                 makedirs=os.makedirs) -> list[dict]:
    """Execute a mount plan; any failure aborts boot (a partially
    mounted mandate is a different, wider/narrower mandate)."""
    if runner is None:
        def runner(argv):
            import subprocess
            return subprocess.run(argv).returncode
    done = []
    for step in plan:
        makedirs(step["guest_path"], exist_ok=True)
        rc = runner(step["argv"])
        if rc != 0:
            raise GuestError(
                f"mount of {step['tag']} at {step['guest_path']} "
                f"failed (rc={rc}); refusing to boot")
        done.append(step)
    return done


# ---------------------------------------------------------------- forwarder

def vsock_connector(cid: int, port: int):
    def connect():
        s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        s.connect((cid, port))
        return s
    return connect


def unix_connector(path: str):
    """Host-side simulation transport (tests / dev): same byte
    stream, unix socket instead of vsock."""
    def connect():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
        return s
    return connect


def _copy(src, dst):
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


class TcpForwarder:
    """Guest loopback TCP -> upstream connector (vsock to host).

    One instance for egress (proxy env points here), one for MCP.
    The forwarder itself makes no policy decision: the host relay
    checks mandate hosts, scans secrets, and receipts."""

    def __init__(self, listen_port: int, connect_upstream,
                 listen_host: str = "127.0.0.1"):
        self.listen_port = listen_port
        self.connect_upstream = connect_upstream
        self.listen_host = listen_host
        self._listener = None
        self._thread = None

    def start(self) -> "TcpForwarder":
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.listen_host, self.listen_port))
        listener.listen(64)
        self.listen_port = listener.getsockname()[1]
        self._listener = listener
        self._thread = threading.Thread(target=self._accept_loop,
                                        daemon=True)
        self._thread.start()
        return self

    def _accept_loop(self):
        while True:
            try:
                client, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,),
                             daemon=True).start()

    def _handle(self, client):
        try:
            upstream = self.connect_upstream()
        except OSError:
            client.close()  # fail closed: no route, no egress
            return
        t = threading.Thread(target=_copy, args=(client, upstream),
                             daemon=True)
        t.start()
        _copy(upstream, client)
        t.join(timeout=5)
        client.close()
        upstream.close()

    def stop(self):
        if self._listener is not None:
            self._listener.close()
            self._listener = None


# ---------------------------------------------------------------- control

def _send_line(sock, obj: dict):
    data = _canonical(obj) + b"\n"
    if len(data) > MAX_CONTROL_LINE:
        raise GuestError("control message too large")
    sock.sendall(data)


def _recv_line(rfile) -> dict:
    line = rfile.readline(MAX_CONTROL_LINE + 1)
    if not line:
        raise GuestError("control channel closed")
    if len(line) > MAX_CONTROL_LINE:
        raise GuestError("control message too large")
    try:
        obj = json.loads(line)
    except ValueError as e:
        raise GuestError(f"bad control message: {e}")
    if not isinstance(obj, dict) or "type" not in obj:
        raise GuestError("control message without type")
    return obj


class GuestControlClient:
    """Guest end of the vsock control channel."""

    def __init__(self, connect):
        self._sock = connect()
        self._rfile = self._sock.makefile("rb")
        self.boot_id = uuid.uuid4().hex

    def hello(self, gcfg: GuestConfig) -> dict:
        _send_line(self._sock, {
            "type": "hello", "config_digest": gcfg.digest,
            "boot_id": self.boot_id})
        resp = _recv_line(self._rfile)
        if resp.get("type") != "hello_ack" or not resp.get("ok"):
            raise GuestError(f"host refused hello: {resp}")
        return resp

    def send_receipt(self, event: dict) -> None:
        _send_line(self._sock, {"type": "receipt", "event": event})

    def resume_check(self, snapshot_id: str, generation: int) -> dict:
        """Ask the host: is this mandate still unrevoked/unexpired
        for this snapshot generation?"""
        _send_line(self._sock, {
            "type": "resume_check", "snapshot_id": snapshot_id,
            "generation": generation, "boot_id": self.boot_id})
        return _recv_line(self._rfile)

    def close(self):
        try:
            self._sock.close()
        except OSError:
            pass


class HostControlServer:
    """Host end: validates hello against the signed config it
    launched, collects guest receipt events, answers resume
    checks from the revocation registry. One connection = one VM.

    `revoked` is a callable(mandate_id) -> bool (e.g. wrapping
    delegation.RevocationRegistry); `on_receipt` receives events
    to fold into the host receipt chain -- guest events are
    claims, the host chain is the record."""

    def __init__(self, *, expected_digest: str, mandate_id: str,
                 expires_at: float | None = None,
                 revoked=lambda mandate_id: False,
                 on_receipt=lambda event: None,
                 snapshots: "SnapshotRegistry | None" = None):
        self.expected_digest = expected_digest
        self.mandate_id = mandate_id
        self.expires_at = expires_at
        self.revoked = revoked
        self.on_receipt = on_receipt
        self.snapshots = snapshots
        self.boot_id = None

    def serve_connection(self, sock) -> None:
        rfile = sock.makefile("rb")
        while True:
            try:
                msg = _recv_line(rfile)
            except (GuestError, OSError):
                return
            kind = msg["type"]
            if kind == "hello":
                ok = msg.get("config_digest") == self.expected_digest
                self.boot_id = msg.get("boot_id") if ok else None
                _send_line(sock, {"type": "hello_ack", "ok": ok,
                                  "host_time": time.time()})
                if not ok:
                    return
            elif kind == "receipt":
                if self.boot_id is None:
                    return  # receipts before hello: drop connection
                self.on_receipt(msg.get("event") or {})
            elif kind == "resume_check":
                _send_line(sock, self._resume_verdict(msg))
            else:
                _send_line(sock, {"type": "error",
                                  "error": f"unknown {kind}"})

    def _resume_verdict(self, msg: dict) -> dict:
        reasons = []
        if self.boot_id is None:
            reasons.append("no hello")
        if self.revoked(self.mandate_id):
            reasons.append("mandate revoked")
        if self.expires_at is not None and \
                time.time() >= self.expires_at:
            reasons.append("mandate expired")
        if self.snapshots is not None:
            err = self.snapshots.check_resume(
                msg.get("snapshot_id"), msg.get("generation"))
            if err:
                reasons.append(err)
        return {"type": "resume_verdict", "ok": not reasons,
                "reasons": reasons, "host_time": time.time(),
                "snapshot_id": msg.get("snapshot_id"),
                "generation": msg.get("generation")}


# ---------------------------------------------------------------- snapshots

class SnapshotRegistry:
    """Host-side snapshot <-> receipt correspondence (VM.md SS3.4).

    A snapshot is registered with the receipt chain head at
    capture time, so "the world at this receipt" is reproducible
    and a resume can be checked against the record. Generation
    increments per resume; a second concurrent resume of the same
    snapshot (clone) is refused, and a stale generation token is
    invalid -- two live copies of one agent identity must not
    both spend the same mandate budget."""

    def __init__(self):
        self._snaps: dict[str, dict] = {}
        self._lock = threading.Lock()

    def register(self, snapshot_id: str, *, config_digest: str,
                 mandate_id: str, receipt_length: int,
                 receipt_head: str,
                 parent_snapshot_id: str | None = None) -> dict:
        with self._lock:
            if snapshot_id in self._snaps:
                raise GuestError(f"snapshot {snapshot_id} exists")
            if parent_snapshot_id is not None and \
                    parent_snapshot_id not in self._snaps:
                raise GuestError("fork parent snapshot unknown; "
                                 "fork requires a registered "
                                 "parent + child mandate")
            rec = {"snapshot_id": snapshot_id,
                   "config_digest": config_digest,
                   "mandate_id": mandate_id,
                   "receipt_length": receipt_length,
                   "receipt_head": receipt_head,
                   "parent_snapshot_id": parent_snapshot_id,
                   "generation": 0, "active_generation": None}
            self._snaps[snapshot_id] = rec
            return dict(rec)

    def begin_resume(self, snapshot_id: str, *,
                     receipt_head: str | None = None) -> int:
        """Claim a resume; returns the new generation. The caller
        sends it to the guest in the resume notice and the guest
        echoes it in resume_check."""
        with self._lock:
            rec = self._snaps.get(snapshot_id)
            if rec is None:
                raise GuestError(f"unknown snapshot {snapshot_id}")
            if receipt_head is not None and \
                    receipt_head != rec["receipt_head"]:
                raise GuestError(
                    "receipt head does not match snapshot record; "
                    "refusing resume against a different history")
            if rec["active_generation"] is not None:
                raise GuestError(
                    "snapshot already resumed and active (clone "
                    "guard); refusing a second live copy")
            rec["generation"] += 1
            rec["active_generation"] = rec["generation"]
            return rec["generation"]

    def check_resume(self, snapshot_id, generation) -> str | None:
        with self._lock:
            rec = self._snaps.get(snapshot_id)
            if rec is None:
                return "unknown snapshot"
            if isinstance(generation, bool) \
                    or not isinstance(generation, int) \
                    or generation != rec["active_generation"]:
                return "stale snapshot generation"
            return None

    def end_resume(self, snapshot_id: str) -> None:
        with self._lock:
            rec = self._snaps.get(snapshot_id)
            if rec is not None:
                rec["active_generation"] = None

    def get(self, snapshot_id: str) -> dict | None:
        rec = self._snaps.get(snapshot_id)
        return dict(rec) if rec else None


# ---------------------------------------------------------------- resume

def _default_reseed() -> dict:
    """Best-effort guest entropy reseed. The kernel side is
    VMGenID (guest kernel reseeds its RNG when the generation id
    changes); userspace must still drop duplicated state: fresh
    boot id, fresh nonces, and seed material mixed into
    /dev/urandom where permitted."""
    result = {"urandom_write": False}
    try:
        with open("/dev/urandom", "wb") as f:
            f.write(os.urandom(64))
        result["urandom_write"] = True
    except OSError:
        pass
    result["fresh"] = os.urandom(16).hex()
    return result


def _default_set_clock(host_time: float) -> bool:
    try:
        time.clock_settime(time.CLOCK_REALTIME, host_time)
        return True
    except (OSError, AttributeError):
        return False


class ResumeHandler:
    """Guest-side resume protocol. `handle` returns the ack dict
    only after every step passes; raising GuestError means no ack
    and the host must not resume the payload."""

    def __init__(self, gcfg: GuestConfig,
                 control: GuestControlClient, *,
                 reseed=_default_reseed,
                 set_clock=_default_set_clock,
                 now=time.time):
        self.gcfg = gcfg
        self.control = control
        self.reseed = reseed
        self.set_clock = set_clock
        self.now = now
        self.session_nonce = os.urandom(16).hex()

    def handle(self, notice: dict) -> dict:
        if notice.get("type") != "resume":
            raise GuestError("not a resume notice")
        snapshot_id = notice.get("snapshot_id")
        generation = notice.get("generation")
        host_time = notice.get("host_time")
        if not snapshot_id or not isinstance(generation, int) \
                or not isinstance(host_time, (int, float)):
            raise GuestError("malformed resume notice")
        steps = []

        # a. entropy + session identity: the restored memory image
        #    contains the pre-snapshot RNG state and nonces.
        seed = self.reseed()
        self.control.boot_id = uuid.uuid4().hex
        self.session_nonce = os.urandom(16).hex()
        steps.append("entropy_reseeded")

        # b. clock: snapshot time is stale by the pause duration.
        skew = host_time - self.now()
        corrected = False
        if abs(skew) > 1.0:
            corrected = bool(self.set_clock(host_time))
            if not corrected and abs(skew) > MAX_CLOCK_SKEW_SECONDS:
                raise GuestError(
                    f"guest clock skew {skew:.0f}s and cannot "
                    f"correct; refusing resume")
        steps.append("clock_corrected" if corrected
                     else "clock_within_skew")

        # c. revocation + expiry recheck with the host, judged on
        #    host time (the guest clock just proved untrustworthy).
        if self.gcfg.expires_at is not None and \
                host_time >= self.gcfg.expires_at:
            raise GuestError("mandate expired during pause; "
                             "refusing resume")
        verdict = self.control.resume_check(snapshot_id, generation)
        if not verdict.get("ok"):
            raise GuestError(
                f"host refused resume: {verdict.get('reasons')}")
        steps.append("revocation_rechecked")

        # d. receipt binding snapshot id + generation.
        event = {"kind": "vm_resume", "snapshot_id": snapshot_id,
                 "generation": generation,
                 "config_digest": self.gcfg.digest,
                 "boot_id": self.control.boot_id,
                 "clock_skew_seconds": skew, "steps": steps}
        self.control.send_receipt(event)
        return {"type": "resume_ack", "ok": True,
                "snapshot_id": snapshot_id,
                "generation": generation, "steps": steps,
                "seed_fresh": seed.get("fresh")}


# ---------------------------------------------------------------- boot CLI

def boot(envelope: dict, *, trusted_pk=None, payload_argv=None,
         control_connect=None, egress_connect=None,
         mcp_connect=None, mount_runner=None,
         exec_payload: bool = True) -> dict:
    """Guest boot sequence. Returns handles (forwarders, control)
    when exec_payload is False (tests); otherwise execs payload
    with proxy env set and never returns on success."""
    gcfg = GuestConfig.from_envelope(envelope, trusted_pk)
    apply_mounts(mount_plan(gcfg), runner=mount_runner)
    control = GuestControlClient(
        control_connect or vsock_connector(HOST_CID,
                                           gcfg.control_port))
    control.hello(gcfg)
    egress = TcpForwarder(
        gcfg.egress_port,
        egress_connect or vsock_connector(HOST_CID, gcfg.egress_port)
    ).start()
    mcp = TcpForwarder(
        gcfg.mcp_port,
        mcp_connect or vsock_connector(HOST_CID, gcfg.mcp_port)
    ).start()
    env = dict(os.environ)
    env.update(gcfg.proxy_env)
    env["MANDGRID_VM_CONFIG_DIGEST"] = gcfg.digest
    handles = {"config": gcfg, "control": control,
               "egress": egress, "mcp": mcp, "env": env}
    if exec_payload:
        if not payload_argv:
            raise GuestError("no payload argv")
        os.chdir(gcfg.config["workspace"]["guest_path"])
        os.execvpe(payload_argv[0], payload_argv, env)
    return handles


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="mandgrid-guest")
    sub = parser.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("boot")
    b.add_argument("--config", required=True,
                   help="signed config envelope JSON")
    # Required: without a pinned host key any self-signed config
    # verifies, which is no verification at all.
    b.add_argument("--trusted-pk", required=True,
                   help="pinned host signer public key (hex)")
    b.add_argument("payload", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    with open(args.config) as f:
        envelope = json.load(f)
    payload = args.payload[1:] if args.payload[:1] == ["--"] \
        else args.payload
    boot(envelope, trusted_pk=args.trusted_pk,
         payload_argv=payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
