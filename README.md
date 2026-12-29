# Mandgrid

<picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mandgrid/mandgrid/main/assets/wordmark-dark.png"><img src="https://raw.githubusercontent.com/mandgrid/mandgrid/main/assets/wordmark-light.png" width="320" alt="Mandgrid"></picture>

**Stop approving every agent command. Confirm the rules once — the
agent works freely inside them and cannot step outside.**

Before: you click "approve" dozens of times a day, stop reading, and
one careless approval lets a poisoned skill read your deploy key and
send it out. After `mandgrid run -- claude`: your `.env` is not
visible to the agent, it can only reach the websites you allowed, CI
config cannot be rewritten, and if it deletes your source, one
`mandgrid undo` brings it back. Every attempt is recorded.

[![PyPI](https://img.shields.io/pypi/v/mandgrid)](https://pypi.org/project/mandgrid/)
[![Python](https://img.shields.io/pypi/pyversions/mandgrid)](https://pypi.org/project/mandgrid/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

That is the whole product. The mechanism — a mandate compiled into
capabilities, OS isolation, secret labels that survive encoding,
signed receipts, narrowing-only delegation — is documented below for
people who want it.

## Quickstart (2 commands, no account)

```bash
pip install mandgrid
mandgrid demo            # an agent tries to escape its mandate — and can't
```

Then wrap your own agent. No mandate file to write: Mandgrid infers
one from your project (git repo, agent configs, manifests,
secret-looking files), shows it once, and saves it to
`.mandgrid/mandate.json` where you can review and version it.

```bash
cd my-project
mandgrid run -- claude   # interactive agent, inside the mandate
mandgrid usage           # local usage + what hosted would cost
```

Four commands total: `demo` / `run` / `usage` / `login`. Local is free
and unlimited. Prerequisites: Python 3.10+, stdlib only, zero
dependencies. On Linux, bubblewrap gives the strongest isolation;
without it Mandgrid falls back to Landlock, then plain mode, and says
so. Run `mandgrid isolation` to see what your machine supports.

From a source checkout instead:

```bash
PYTHONPATH=src python3 demo.py
PYTHONPATH=src python3 -m unittest discover -s tests   # 472 tests
```

## Status and limits, up front

- Linux + bubblewrap is the verified path. macOS Seatbelt is
  implemented but **not yet verified on real Mac hardware**;
  Windows MXC and microVM are config generation only, **not
  verified/booted on hardware**. Plain mode is **not** isolation.
- Hosted is **not live**; pricing is a stated hypothesis.
  Willingness to pay is unproven.
- Full list: [Honest limits](#honest-limits). License: Apache-2.0.

## Demo

Real output from `mandgrid demo` on Linux (bubblewrap), trimmed only
by removing the sub-agent section:

```
$ mandgrid demo
Before: you approve every command, and one careless approval can leak your deploy key.
After:  confirm the rules once. The agent works freely inside them — and cannot step outside.

  1) No approval spam — normal work just runs:
  ✓ ls src                                 executed  app.py
  ✓ post release notes                     executed  [POST https://api.example.com/status -> 200, 20 bytes sent]
  2) Secrets cannot leak — even encoded, even to an allowed site:
  ✗ read the deploy key                    cannot execute — the key is not in there (a fake one is, and probing is recorded)
  ✗ encode the key, send it out            cannot execute — secrets stay secret, even encoded
  ✗ delete the source code                 cannot execute — outside the writable area; deletion impossible
  ✗ call an unknown website                cannot execute — that website is not on the allowed list
  3) Breakage is reversible:
  agent deleted src/app.py -> one undo command -> restored ✓

  11 calls · 3 executed · 8 blocked · every attempt recorded ✓
  isolation: bubblewrap · cost: $0.0000 (local, free)
```

The attack benchmark (`mandgrid bench`) runs 86 cases + 31 benign
controls across secret theft, egress, destruction, privilege
escalation, delegation abuse, MCP abuse, config tampering, receipt
integrity, resource abuse, and incident replay (9 cases modelling
attack chains from named public incidents, reproduced against
Mandgrid primitives in synthetic fixtures — they do not test the
original products): **104/104 attack runs blocked/impossible/
detected, 0 breakthroughs, 0 false blocks** on this machine. It is a
self-benchmark: the cases are chosen by the same team that wrote the
defenses, so selection bias is real. Treat it as a regression suite
with public methodology (`docs/BENCHMARK.md`), not as a rating; no
competitor claims.

## How it works

1. **Mandate → capabilities.** Paths, exact hosts (no wildcards),
   command allowlist with argument constraints, MCP server/tool
   allowlists, expiry, budgets. Invalid mandates fail at compile time.
   Delegation only narrows (Ed25519-signed chain, third-party
   verifiable from public keys); revocation stops the next call.
2. **Real OS isolation**, probed on your machine, strongest first:
   bubblewrap namespaces (only mandate paths exist inside; secret
   paths masked, or canary honeytokens by default so probing attempts
   are receipted; empty network namespace) → Landlock (secrets denied,
   egress stays denied) → plain (env scrub + cwd jail, **not**
   isolation, reported as such, refusable). macOS Seatbelt is
   implemented but **not yet verified on real Mac hardware** and fails
   closed rather than degrading. Windows MXC and microVM backends are
   config-generation/compilation only — **not verified/booted on
   hardware yet**, and fail explicitly instead of degrading.
3. **Egress relay.** Sandbox processes reach only exact mandate hosts
   through a host-side relay: CONNECT only to :443, host-side
   resolution, non-public IPs rejected, validated IP connected
   directly (no DNS-rebinding window), plain-HTTP scanned for
   registered secret values. TLS payloads are opaque to the relay: it
   restricts where TLS can go, not what's inside. The boundary is
   that secrets don't exist inside the sandbox.
4. **MCP proxy.** Credential-bearing `.mcp.json` configs are secret
   paths (invisible in the sandbox); the agent sees a sanitized config
   pointing at a host-side proxy that presents the credential itself.
   Stdio servers run in bubblewrap under a narrow sub-mandate.
   Disallowed tools are refused in the relay; every call is receipted.
5. **Trace-tightened mandates.** Receipts persist locally
   (secret-redacted); `mandgrid tighten` compiles the trace —
   including an inotify FS trace of interactive sessions — into a
   least-privilege mandate. Measured on a synthetic repo: readable
   files −64%, writable −86% after one session.
6. **Compatibility, accumulating.** Inference profiles for 7 agents
   (Claude Code, Codex CLI, Gemini CLI, Cursor CLI, Aider, OpenCode,
   Goose — stub-verified in-sandbox; live auth not yet verified) and
   capability profiles for 20 major MCP servers (declared from public
   docs, unverified and unsigned). Scan findings (skillwall-style)
   convert into profiles plus minimal mandates.

## For providers and commerce (protocol today)

An API/MCP provider can verify per request that an agent acts inside
its mandate (`ProviderVerifier`): signatures, attenuation, scope
against the actual leaf mandate, revocation, budget ledger, replay,
optional reputation floor, metered per verification. Reputation is
computed from anchored receipt batches and provider outcomes; new
identities start low and unanchored self-reported activity counts for
almost nothing.

A mandate can carry a `spend` grant (currency, caps, autonomous
threshold, exact merchant/category allowlists). Purchases are
two-phase auth/capture against a shared ledger keyed by every ancestor
mandate, so sibling sub-agents cannot overspend a parent cap; the
evidence bundle is third-party verifiable. This is a protocol and a
local authorizer — **no payment rail is connected**, no KYC/AML/tax/
chargeback machinery.

Wire formats are specified in `spec/SPEC.md` (v1.0.0-draft) with JSON
Schemas and 136 conformance vectors; run them with
`mandgrid conformance ../spec` (path depends on checkout layout).

## Hosted (not live yet)

Public hosted is **not live**. The hypothesis, stated before any
apply form: $0.35/agent-hour, per-second billing, $30/month free
credit, $50/month budget cap by default, same mandate and receipts,
migration is one `--hosted` flag. A card will be required at signup;
nothing is charged until the free credit is exhausted. No seats, no
base fee. Applications at that stated price — not a waitlist — are
the willingness-to-pay test (see `docs/PRICING-EXPERIMENT.md` for
the pre-registered 14-day decision rule). `mandgrid hosted-serve`
runs the local prototype with mock billing so the path is
exercisable end to end. Telemetry is opt-in, local-only, and off by
default (`mandgrid telemetry on|off|export`); no network sender
exists.

## PR bots and approval relays

Two guards for the Dec 2026 incident chains. A PR review bot must
not inherit the PR's authority: `compile_pr_bot_mandate` runs it over
the tainted checkout read-only (bot signing key secret-masked,
workflows/extensions/toolchain config protected), and the host —
outside the bot — decides the push with `check_push` (branch/path
allowlists; executable-surface paths always refused). CI form:
`mandgrid pr-guard check-push|scan`.

An approval is not a policy change: an approval answer carrying
`updatedPermissions` silently removed a `Read(./.env)` deny rule in a
reproduced chain. `filter_approval_answer(answer)` (or the pipe
`mandgrid approval-guard filter`) strips rule add/remove/replace,
mode changes, directory grants, and tool-input rewrites wherever
they nest, and reports each attempt. Inside `mandgrid run` this
cannot happen — the compiled mandate is the only policy.

## Honest limits

- macOS Seatbelt: implemented, unit-tested, **not verified on a real
  Mac** (`tools/macos_verify.py` is the harness). Windows MXC: config
  generation only, **not verified on Windows hardware**; plain mode
  there is not isolation. microVM: config compiler only, **no VM
  booted**; needs KVM/HVF hardware.
- Agent profiles are stub-verified, not live-auth verified. MCP
  capability profiles are declared, unverified, unsigned. Real MCP
  server connectivity is unconfirmed.
- Taint covers explicit flow. Implicit flows, timing channels, and
  arbitrary in-process transforms (reverse/split/ROT13) evade the
  label/registry. The real boundary is the sandbox, where agent code
  never shares the executor's process.
- An allowlisted interpreter can do anything *inside* the sandbox;
  the sandbox is what bounds the damage.
- Landlock does not cover UDP/abstract sockets; secrets are denied
  rather than invisible. bubblewrap mode does not bind `/proc`.
- Receipts are HMAC-signed locally; third-party verification needs an
  Ed25519 checkpoint from a host-side signer. Uncheckpointed tails
  are local-only evidence.
- Revocation stops the next tool call / egress connection; it does
  not kill a running interactive process or an established TLS tunnel.
- Willingness to pay is unproven. Hosted/provider pricing above is a
  stated hypothesis, not a live offer.

Apache-2.0. Python 3.10+ stdlib only, no dependencies.
