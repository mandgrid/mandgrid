# Capability profile registry

The driver-ecosystem asset (PLATFORM.md §2.3): one declared,
signable capability profile per tool / MCP server / API / skill —
what hosts it needs, what paths it reads/writes, which env keys
carry its secret, and which tools it exposes at what risk.

- Schema: `mandgrid-capability-profile/1`
  (see `src/mandgrid/profiles.py` for the definition and validator)
- Registry: `registry.json` (`mandgrid-capability-registry/1`),
  generated from `PROFILES` in `src/mandgrid/profiles.py`;
  `tests/test_profiles.py` keeps the two in sync.
- Adding a profile: one entry in `PROFILES` + regenerate
  `registry.json`.

## Honesty status

All 20 bundled profiles are **unverified**: written from public
documentation, no live connection was made. Verification status is
a required field (`unverified` / `declared` / `stub_verified` /
`live_verified`) and verified statuses require a date and method —
the registry cannot silently claim more than was checked.

Iteration 28 added the probe -> diff -> promote -> sign pipeline
(`promote_profile`, `tools/verify_profiles.py`). No upstream MCP
server was available locally and none was fetched, so five
auth-free stdio profiles (filesystem, git, memory,
sequential-thinking, time) were probed against Mandgrid's own
reference servers (`src/mandgrid/reference_mcp.py`) and promoted
to **stub_verified** in `stub-verified.json`. That verifies the
pipeline and transport, not the upstream servers; the bundled
registry stays unverified until real packages are probed
(`live_verified`). The stub-verified signer is an ephemeral local
identity — pin a trusted verifier key before treating a signature
as authority.

Profiles that fetch arbitrary URLs (fetch, playwright) declare
`network: "arbitrary_url"` instead of a fake host list: no
exact-host mandate can contain them, and inference says so.

## How inference uses profiles

When `.mcp.json` declares a server matching a profile (package
string in args, server name, or remote host), `infer_mandate`
adds the profile's exact hosts, records the profile id in the
mandate (`capability_profiles`), and notes secret requirements
and arbitrary-network warnings. Tool allowlists are *not*
auto-applied from unverified profiles — an incomplete tool list
would break the server. A stub/live-verified profile with a valid
signature does contribute its allowlist as mandate `mcp_tools`,
but only when every declared MCP server is covered (a partial
allowlist would refuse the unverified servers entirely).

## Signing

`sign_profile(profile, identity)` / `verify_profile_signature`
(Ed25519 over the canonical body digest). A pinned, signed
profile whose contents change fails verification offline — the
driver-signing half of the analogy. The bundled registry is
unsigned until a publisher/verifier identity exists.
