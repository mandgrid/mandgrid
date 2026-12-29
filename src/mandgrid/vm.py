"""VM layer (VM-1): mandate -> VM device configuration compiler.

Design: ~/workspace/mandgrid-infra/platform/VM.md. The mandate
semantics do not change when the execution form becomes a VM; only
the compilation target does. Today a mandate compiles to bubblewrap
bind mounts; here the same mandate compiles to a VM device
configuration:

  read grant      -> virtio-fs share (read-only)
  write grant     -> virtio-fs share (rw)
  secret path     -> NOT SHARED. The guest cannot see it because it
                     was never given to the VM. A grant that merely
                     *contains* a secret subtree is split into child
                     shares around it, recursively, so no share is
                     an ancestor of a secret path. Hardlinks to
                     secret files inside a grant are excluded the
                     same way (inode identity, not path names).
  protected path  -> read-only share; write grants containing one
                     are split around it.
  hosts (egress)  -> no NIC at all. A vsock channel to the host-side
                     egress relay (same relay, same checks, same
                     receipts as the bubblewrap form).
  MCP proxy       -> vsock channel to the host-side proxy;
                     credentials stay host-side.
  agent_config    -> copy-mode share (ephemeral copy, real config
                     untouched), as with the bubblewrap home copy.
  budget / ttl    -> vCPU/memory allocation + wall-clock limit,
                     enforced host-side.

The compiled configuration is machine-readable JSON, digestible and
signable with the existing Ed25519 identity (software attestation,
VM.md SS2.4 stage 1): a receipt genesis can embed the signed config
so a third party can verify what VM was supposed to run.

What this module is NOT: a VMM. Mandgrid does not write one
(libkrun / Cloud Hypervisor / Firecracker are the runtimes). This
module generates the configuration and the launch plan; actually
booting a VM needs KVM (Linux) or Hypervisor.framework (macOS),
neither of which exists in the current dev environment
(no /dev/kvm, verified 2026-12-28). Execution therefore raises
VmUnavailableError explicitly -- never a silent degrade to a weaker
backend. Launch argv shapes are generated from the runtimes'
documented CLIs and are marked unverified_on_hardware until VM-2
runs them on real hardware.

virtio-fs caveat (VM.md SS2.1): a share daemon must itself be
confined to the share range (Landlock/seccomp, separate process);
the config records that requirement per share daemon. Symlinks
inside a grant that point outside the grant are excluded from
shares and listed, rather than trusted to the daemon.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

from . import ed25519
from .kernel import Capabilities, MandateError, compile_mandate

SCHEMA = "mandgrid-vm/1"

# vsock ports the guest forwarder dials (host side is the relay /
# MCP proxy, unchanged). Guest CID is assigned by the VMM; 3 is the
# conventional first guest CID.
VSOCK_EGRESS_PORT = 18080
VSOCK_MCP_PORT = 18081
VSOCK_CONTROL_PORT = 18082
GUEST_CID = 3


class VmConfigError(MandateError):
    """A mandate that cannot be compiled to a VM configuration."""


class VmUnavailableError(RuntimeError):
    """VM execution was requested but no VM runtime can run here.

    Raised instead of silently degrading to namespace isolation:
    the caller asked for a hardware boundary and must be told it
    does not exist on this machine."""


# ---------------------------------------------------------------- shares

def _under(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _contains(path: Path, roots) -> bool:
    """True if any root is `path` itself or lives beneath it."""
    return any(r == path or path in r.parents for r in roots)


class _ShareSplitter:
    """Expand a grant into shares that contain no excluded subtree
    and no hardlink to a secret file."""

    def __init__(self, caps: Capabilities):
        from .isolation import _secret_inode_info
        inodes, multi = _secret_inode_info(caps)
        # Only scan trees when a secret hardlink can exist at all
        # (same fast path as isolation.find_secret_hardlinks).
        self.secret_inodes = inodes if multi else set()
        self.excluded_symlinks: list[str] = []

    def _needs_split(self, grant: Path, excluded) -> bool:
        """True if sharing `grant` whole would leak: a secret
        hardlink inside it, or a symlink pointing outside the
        grant / into an excluded subtree. Config compilation is
        per-session, not per-call, so a tree walk is acceptable;
        the hardlink inode set is empty unless a secret file is
        multi-linked (fast path)."""
        stack = [grant]
        while stack:
            p = stack.pop()
            if p != grant and any(_under(p, e) for e in excluded):
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if os.path.islink(p):
                target = Path(os.path.realpath(p))
                if any(_under(target, e) for e in excluded) \
                        or not _under(target, grant):
                    return True
                continue
            if os.path.isdir(p):
                try:
                    with os.scandir(p) as it:
                        stack.extend(Path(e.path) for e in it)
                except OSError:
                    continue
            elif (st.st_dev, st.st_ino) in self.secret_inodes:
                return True
        return False

    def expand(self, grant: Path, excluded: tuple) -> list[Path]:
        """Shares covering `grant` minus every excluded subtree and
        minus secret-hardlink files. No returned share is an
        ancestor of (or equal to) an excluded path."""
        if any(_under(grant, e) for e in excluded):
            return []
        if not _contains(grant, excluded) \
                and not self._needs_split(grant, excluded):
            return [grant]
        if not grant.is_dir() or grant.is_symlink():
            # A single file that is / contains an exclusion, or is a
            # secret hardlink: nothing shareable here.
            return []
        shares: list[Path] = []
        try:
            with os.scandir(grant) as it:
                children = sorted((Path(e.path) for e in it),
                                  key=lambda p: p.name)
        except OSError:
            return []
        for child in children:
            if child.is_symlink():
                target = Path(os.path.realpath(child))
                if any(_under(target, e) for e in excluded) \
                        or not _under(target, grant):
                    # A symlink escaping the grant (or into an
                    # excluded subtree) is not shared; the guest
                    # must not be able to follow it host-side.
                    self.excluded_symlinks.append(str(child))
                    continue
                shares.append(child)
                continue
            shares.extend(self.expand(child, excluded))
        return shares


def _guest_path(host: Path, workspace: Path) -> str:
    if host == workspace:
        return "/workspace"
    if _under(host, workspace):
        return "/workspace/" + host.relative_to(workspace).as_posix()
    digest = hashlib.sha256(str(host).encode()).hexdigest()[:12]
    return f"/mandgrid/ext/{digest}/{host.name}"


def _compile_shares(caps: Capabilities):
    splitter = _ShareSplitter(caps)
    raw = []  # (host_path, readonly, purpose)
    for p in caps.read_paths:
        for share in splitter.expand(p, caps.secret_paths):
            raw.append((share, True, "read"))
    for p in caps.write_paths:
        # Write shares must exclude secrets (read+modify) and
        # protected paths (modify) alike.
        excluded = caps.secret_paths + caps.protected_paths
        for share in splitter.expand(p, excluded):
            raw.append((share, False, "write"))
    for p in caps.protected_paths:
        for share in splitter.expand(p, caps.secret_paths):
            raw.append((share, True, "protected"))

    # Merge identical host paths: writable wins, purposes union.
    merged: dict[Path, dict] = {}
    for host, readonly, purpose in raw:
        entry = merged.setdefault(
            host, {"host_path": str(host), "readonly": readonly,
                   "purposes": set()})
        entry["readonly"] = entry["readonly"] and readonly
        entry["purposes"].add(purpose)
    shares = list(merged.values())
    # Drop a share fully covered by an ancestor share with at least
    # as much access (ancestor rw covers descendant anything;
    # ancestor ro covers descendant ro). Ancestor ro + descendant
    # rw (nested write grant) and ancestor rw + descendant ro
    # (protected inside a write grant -- already split, but a read
    # grant can still nest) are both kept: guest mount nesting is
    # how the narrower rule wins.
    kept = []
    for share in shares:
        host = Path(share["host_path"])
        covered = False
        for other in shares:
            if other is share:
                continue
            ohost = Path(other["host_path"])
            if ohost != host and _under(host, ohost) and (
                    not other["readonly"] or share["readonly"]):
                # Keep the covered share's purposes visible on the
                # covering share (e.g. protected inside a read
                # grant) so auditors see why it is read-only.
                other["purposes"] |= share["purposes"]
                covered = True
                break
        if not covered:
            kept.append(share)
    kept.sort(key=lambda s: s["host_path"])
    for i, share in enumerate(kept):
        share["tag"] = f"mandgrid-share-{i}"
        share["guest_path"] = _guest_path(Path(share["host_path"]),
                                          caps.workspace)
        share["purposes"] = sorted(share["purposes"])
        share["transport"] = "virtio-fs"
        # The share daemon is part of the boundary (VM.md SS2.1):
        # it must run confined to exactly this range.
        share["daemon_confinement"] = (
            "separate process, Landlock/seccomp confined to "
            "host_path; required, not optional")
    return kept, splitter.excluded_symlinks


# ---------------------------------------------------------------- compiler

def compile_vm_config(mandate, *, vcpus: int = 2,
                      memory_mib: int = 2048,
                      snapshot_policy: str = "manual",
                      now: float | None = None) -> dict:
    """Compile a mandate (dict or Capabilities) to a VM config dict.

    The result is JSON-serializable and deterministic for a given
    mandate + filesystem shape, so its digest can be signed and
    embedded in a receipt genesis (software attestation)."""
    caps = mandate if isinstance(mandate, Capabilities) \
        else compile_mandate(mandate, now=now)
    if vcpus <= 0 or memory_mib < 128:
        raise VmConfigError("vcpus must be >= 1, memory_mib >= 128")
    if snapshot_policy not in ("manual", "pre-risky", "off"):
        raise VmConfigError(
            "snapshot_policy must be manual|pre-risky|off")

    shares, excluded_symlinks = _compile_shares(caps)
    # Invariant, checked not assumed: no share may contain a secret.
    for share in shares:
        host = Path(share["host_path"])
        for secret in caps.secret_paths:
            if _under(secret, host):
                raise VmConfigError(
                    f"internal: share {host} would contain secret "
                    f"{secret}; refusing to emit config")

    import time
    wall = caps.expires_at - (now if now is not None else time.time())
    if caps.budget_exec_seconds is not None:
        wall = min(wall, caps.budget_exec_seconds)

    config = {
        "schema": SCHEMA,
        "workspace": {"host_path": str(caps.workspace),
                      "guest_path": "/workspace"},
        "shares": shares,
        "excluded": {
            # Named so an auditor can see what was withheld; the
            # guest never receives these paths at all.
            "secret_paths": [str(p) for p in caps.secret_paths],
            "symlinks_escaping_grants": excluded_symlinks,
        },
        "network": {
            "nic": None,  # no network device, by construction
            "vsock": {
                "guest_cid": GUEST_CID,
                "egress": {
                    "port": VSOCK_EGRESS_PORT,
                    "relay": "host-side egress relay (mandate "
                             "host check, verified-IP connect, "
                             "secret scan, receipt)",
                    "hosts": sorted(caps.hosts),
                    "host_budgets": dict(sorted(
                        caps.host_budgets.items())),
                    "guest_proxy_env": {
                        "HTTPS_PROXY":
                            f"http://127.0.0.1:{VSOCK_EGRESS_PORT}",
                        "HTTP_PROXY":
                            f"http://127.0.0.1:{VSOCK_EGRESS_PORT}",
                    },
                },
                "control": {
                    "port": VSOCK_CONTROL_PORT,
                    "protocol": "guest agent hello / receipt "
                                "events / snapshot resume "
                                "protocol (mandgrid.guest); "
                                "resume ack gates payload",
                },
                "mcp": {
                    "port": VSOCK_MCP_PORT,
                    "proxy": "host-side MCP proxy; credentials "
                             "never enter the guest",
                    "servers": (list(caps.mcp_servers)
                                if caps.mcp_servers is not None
                                else None),
                    "tools": ({s: sorted(t) for s, t in
                               sorted(caps.mcp_tools.items())}
                              if caps.mcp_tools is not None
                              else None),
                },
            },
        },
        "agent_config": {
            "mode": "copy" if caps.agent_config else None,
            "entries": list(caps.agent_config),
            "guest_home": "/home/agent",
            "note": "ephemeral copy shared rw; the real config "
                    "is never shared",
        },
        "resources": {
            "vcpus": vcpus,
            "memory_mib": memory_mib,
            "wall_clock_seconds": max(0.0, wall),
            "budget_calls": caps.budget_calls,
            "budget_exec_seconds": caps.budget_exec_seconds,
            "expires_at": caps.expires_at,
        },
        "snapshot": {
            "policy": snapshot_policy,
            "fork_requires": "child mandate via delegation chain "
                             "(attenuated, budget-split)",
            "restore_protocol": [
                "reseed guest entropy",
                "correct guest clock",
                "recheck revocation registry before resuming",
                "record snapshot id in receipt chain",
            ],
        },
        "guest_shim": {
            # Command allowlists cannot be enforced inside a guest
            # that runs arbitrary binaries (VM.md SS2.6); they are
            # recorded for the shim/receipt layer, while the
            # enforceable boundary is shares + vsock relays.
            "commands": {name: {
                "allowed_arg_prefixes":
                    list(rule.allowed_arg_prefixes),
                "max_args": rule.max_args}
                for name, rule in sorted(caps.commands.items())},
            "enforcement": "advisory in guest; boundary is host-side",
        },
        "env_keys": sorted(caps.env),  # values injected at launch,
                                       # never in the signed config
    }
    config["digest"] = config_digest(config)
    return config


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True,
                      separators=(",", ":")).encode()


def config_digest(config: dict) -> str:
    body = {k: v for k, v in config.items() if k != "digest"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def sign_vm_config(config: dict, identity) -> dict:
    """Sign a compiled config with an Ed25519 Identity (delegation).

    Returns an envelope a third party can verify with only the
    signer's public key -- the software-attestation stage of
    VM.md SS2.4."""
    digest = config_digest(config)
    if config.get("digest") not in (None, digest):
        raise VmConfigError("config digest does not match contents")
    sig = identity.sign(_canonical(
        {"schema": SCHEMA, "digest": digest}))
    return {"config": config, "digest": digest,
            "signer_pk": identity.public_key_hex,
            "signature": sig.hex()}


def verify_vm_config(envelope: dict,
                     trusted_pk: str | bytes | None = None) -> bool:
    try:
        config = envelope["config"]
        digest = envelope["digest"]
        signer_pk = envelope["signer_pk"]
        sig = bytes.fromhex(envelope["signature"])
    except (KeyError, TypeError, ValueError):
        return False
    if config_digest(config) != digest:
        return False
    if trusted_pk is not None:
        trusted = trusted_pk.hex() if isinstance(trusted_pk, bytes) \
            else trusted_pk
        if trusted != signer_pk:
            return False
    return ed25519.verify(
        bytes.fromhex(signer_pk),
        _canonical({"schema": SCHEMA, "digest": digest}), sig)


# ---------------------------------------------------------------- launch

def vm_launch_plan(config: dict, *, runtime: str = "libkrun",
                   kernel: str = "<guest-kernel>",
                   rootfs: str = "<guest-rootfs>") -> dict:
    """Launch plan (argv + share daemons) for a runtime.

    Generated, not executed, and marked unverified_on_hardware:
    these argv shapes follow the runtimes' documented CLIs but no
    VM has booted from them yet (VM-2 needs real hardware)."""
    shares = config["shares"]
    res = config["resources"]
    daemons = [[
        "virtiofsd", f"--socket-path=/run/mandgrid/{s['tag']}.sock",
        f"--shared-dir={s['host_path']}",
        "--cache=never",
    ] + (["--readonly"] if s["readonly"] else [])
        for s in shares]
    if runtime == "firecracker" and shares:
        # Firecracker has no virtio-fs (VM.md SS1.4): a mandate
        # with workspace shares cannot compile to it. Refuse
        # rather than silently dropping the workspace.
        raise VmConfigError(
            "firecracker has no virtio-fs; mandate shares cannot "
            "be presented. Use libkrun/cloud-hypervisor, or a "
            "rootfs-resident workspace form (not yet built).")
    if runtime == "cloud-hypervisor":
        argv = ["cloud-hypervisor",
                "--kernel", kernel,
                "--disk", f"path={rootfs}",
                "--cpus", f"boot={res['vcpus']}",
                "--memory", f"size={res['memory_mib']}M,shared=on"]
        for s in shares:
            argv += ["--fs",
                     f"tag={s['tag']},"
                     f"socket=/run/mandgrid/{s['tag']}.sock"]
        argv += ["--vsock",
                 f"cid={config['network']['vsock']['guest_cid']},"
                 "socket=/run/mandgrid/vsock.sock",
                 "--serial", "tty", "--console", "off"]
        # Deliberately no --net: egress is vsock relay only.
    elif runtime == "libkrun":
        argv = ["krunvm", "create", "--name", "mandgrid-agent",
                "--cpus", str(res["vcpus"]),
                "--mem", str(res["memory_mib"])]
        for s in shares:
            argv += ["--volume",
                     f"{s['host_path']}:{s['guest_path']}"
                     + (":ro" if s["readonly"] else "")]
        argv += ["--vsock",
                 f"{config['network']['vsock']['egress']['port']}:"
                 "/run/mandgrid/egress.sock"]
    elif runtime == "firecracker":
        argv = ["firecracker", "--api-sock",
                "/run/mandgrid/firecracker.sock",
                "--config-file", "/run/mandgrid/vm-config.json"]
    else:
        raise VmConfigError(f"unknown VM runtime: {runtime!r}")
    return {"runtime": runtime, "argv": argv,
            "share_daemons": daemons,
            "nic": None,
            "verified_on_hardware": False,
            "note": "generated launch plan; boot requires KVM "
                    "(Linux) or Hypervisor.framework (macOS) "
                    "hardware verification (VM-2)"}


# ---------------------------------------------------------------- backends

def vm_runtime_available() -> tuple[bool, str]:
    """(available, reason). Honest probe, no silent degrade."""
    if sys.platform.startswith("linux"):
        if os.path.exists("/dev/kvm") and os.access("/dev/kvm",
                                                    os.R_OK | os.W_OK):
            return True, "/dev/kvm present"
        return False, ("no usable /dev/kvm on this machine; VM "
                       "backend needs KVM (Linux) or "
                       "Hypervisor.framework (macOS) hardware")
    if sys.platform == "darwin":
        return False, ("macOS VM backend (libkrun/HVF) not yet "
                       "implemented; config compilation works, "
                       "execution does not")
    return False, f"no VM backend for platform {sys.platform!r}"


class VmRunner:
    """Runner-protocol object for the VM backend.

    Same interface as isolation.Runner (callable + run_interactive
    + backend/isolation_name + cleanup), so Executor/Session can
    hold any backend interchangeably. Execution raises
    VmUnavailableError until VM-2 lands on real hardware; config
    compilation and launch plans work everywhere."""

    backend = "vm"
    isolation_name = "vm"

    def __init__(self, *, runtime: str = "libkrun", **_ignored):
        self.runtime = runtime

    def compile_config(self, caps, **kw) -> dict:
        return compile_vm_config(caps, **kw)

    def launch_plan(self, caps, **kw) -> dict:
        return vm_launch_plan(compile_vm_config(caps),
                              runtime=self.runtime, **kw)

    def _refuse(self):
        _ok, reason = vm_runtime_available()
        raise VmUnavailableError(
            f"VM execution unavailable: {reason}. Refusing to "
            "degrade silently to namespace isolation; choose "
            "isolation='bubblewrap'/'seatbelt'/'landlock' "
            "explicitly, or run on VM-capable hardware.")

    def __call__(self, argv, caps, env, stdin_text, timeout,
                 read_only_writes=False):
        self._refuse()

    def run_interactive(self, argv, caps, env, *, input_fd=None,
                        output_fd=None):
        self._refuse()

    def cleanup(self):
        pass

    stop = cleanup


class Backend:
    """One isolation backend behind a uniform interface.

    Existing backends (bubblewrap/seatbelt/landlock/plain) and the
    VM backend are interchangeable: ``available()`` probes honestly,
    ``make_runner()`` returns a Runner-protocol object."""

    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description

    def available(self) -> bool:
        if self.name == "vm":
            return vm_runtime_available()[0]
        from .isolation import available_backends
        return bool(available_backends().get(self.name))

    def make_runner(self, **kw):
        if self.name == "vm":
            return VmRunner(**{k: v for k, v in kw.items()
                               if k == "runtime"})
        from .isolation import best_runner
        return best_runner(require=self.name, **kw)


BACKENDS = {
    "bubblewrap": Backend(
        "bubblewrap", "Linux namespaces; secret paths unbound, "
                      "empty net ns + egress relay"),
    "seatbelt": Backend(
        "seatbelt", "macOS sandbox-exec profile from mandate"),
    "landlock": Backend(
        "landlock", "Linux Landlock FS + TCP rules (no relay)"),
    "plain": Backend(
        "plain", "env scrub + cwd jail only; NOT isolation"),
    "vm": Backend(
        "vm", "microVM (libkrun/Cloud Hypervisor); mandate "
              "compiles to device config, secret never shared, "
              "no NIC + vsock relay"),
}


def get_backend(name: str) -> Backend:
    try:
        return BACKENDS[name]
    except KeyError:
        raise VmConfigError(
            f"unknown isolation backend {name!r}; known: "
            f"{sorted(BACKENDS)}") from None


def all_backends() -> dict:
    """name -> available, including the VM backend."""
    return {name: b.available() for name, b in BACKENDS.items()}
