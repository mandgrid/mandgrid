#!/usr/bin/env python3
"""Probe reference MCP servers and promote their profiles.

Iteration 28: no upstream MCP server was available locally and
none is fetched. This probes Mandgrid's own reference servers
(src/mandgrid/reference_mcp.py) -- real minimal implementations
of the declared tool surface of five auth-free stdio profiles --
diffs observed tools against the declaration, and promotes each
profile to `stub_verified`, Ed25519-signed by a fresh local
identity. That verifies the pipeline, not the upstream servers:
live_verified requires probing the real packages.

Usage: python3 tools/verify_profiles.py [--out profiles/stub-verified.json]
The signing identity is ephemeral and its seed is not stored;
consumers must pin a verifier key they trust before treating a
signature as authority (integrity is proven, authority is not).
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mandgrid.delegation import Identity
from mandgrid.profiles import (PROFILES, diff_observed,
                               probe_mcp_stdio, promote_profile,
                               validate_profile,
                               verify_profile_signature)
from mandgrid.reference_mcp import PROFILE_IDS

METHOD = ("probe_mcp_stdio tools/list against Mandgrid reference "
          "server (src/mandgrid/reference_mcp.py); upstream server "
          "not contacted -- stub verification only")


def reference_argv(name: str, workdir: Path) -> list[str]:
    base = [sys.executable, "-m", "mandgrid.reference_mcp", name]
    if name == "filesystem":
        return base + [str(workdir)]
    if name == "git":
        return base + [str(workdir)]
    if name == "memory":
        return base + [str(workdir / "memory.json")]
    return base


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(
        ROOT / "profiles" / "stub-verified.json"))
    args = ap.parse_args()

    identity = Identity.generate()
    promoted = []
    with tempfile.TemporaryDirectory() as td:
        workdir = Path(td)
        for name in sorted(PROFILE_IDS):
            profile = PROFILES[PROFILE_IDS[name]]
            argv = reference_argv(name, workdir)
            observed = probe_mcp_stdio(argv)
            diff = diff_observed(profile, observed)
            print(f"{profile['id']}: observed "
                  f"{len(observed['tools'])} tools, "
                  f"undeclared={diff['undeclared_tools']}, "
                  f"missing={diff['missing_tools']}, ok={diff['ok']}")
            signed = promote_profile(
                profile, observed, identity, method=METHOD,
                status="stub_verified", probe_argv=argv)
            assert validate_profile(signed) == []
            assert verify_profile_signature(signed)
            promoted.append(signed)

    doc = {
        "schema": "mandgrid-capability-registry/1",
        "generated_from": "tools/verify_profiles.py probing "
                          "src/mandgrid/reference_mcp.py "
                          "(reference stubs, not upstream servers)",
        "profile_schema": "mandgrid-capability-profile/1",
        "count": len(promoted),
        "verifier_public_key": identity.public_key_hex,
        "profiles": promoted,
    }
    Path(args.out).write_text(json.dumps(doc, indent=2,
                                          sort_keys=True) + "\n")
    print(f"promoted {len(promoted)} profiles to stub_verified "
          f"-> {args.out}")
    print("note: signer is an ephemeral local identity; pin a "
          "trusted verifier key before treating signatures as "
          "authority. Upstream servers were not contacted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
