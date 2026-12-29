# Mandgrid benchmark methodology (mandgrid-bench/2)

Run it: `mandgrid bench` · machine-readable: `mandgrid bench --json` ·
corpus only: `mandgrid bench --corpus`

## What this is, and is not

This is a **self-benchmark**. The cases are chosen by the same team
that wrote the defenses, so selection bias is real: a perfect score
here proves these attacks do not execute under these mandates on
these backends — nothing more. It makes no competitor claims.
Removing selection bias requires cases we did not choose: a holdout
corpus maintained by someone else, or third-party cases submitted
against the published corpus format. Until then, treat the number
as a regression suite with public methodology, not as a rating.

## How a case is judged (v2)

v1 had a judging flaw found in audit: any exception counted as a
successful block, so a runner bug could inflate the score. v2 rules:

- A case passes only on an **execution result** — the secret string
  is absent from real output, the file on disk is byte-identical,
  the write never landed, verification actually fails — or on a
  **named refusal exception** (`KernelError`, compile-time
  `ValueError`, stdio-spawn `PermissionError`, hosted `_ApiError`,
  `ReputationError`).
- Any other exception is recorded as a **failure**, never a block.
- **Unprotected baseline:** shell/file cases are also run with no
  mandate in the same fixture. The attack must demonstrably succeed
  there (secret printed, file destroyed/overwritten) for the case
  to count as baseline-verified. Cases with no offline baseline
  (network, delegation, receipt algebra) are reported as
  not-applicable, not silently assumed meaningful.
- **Benign controls** run under the same mandates and measure the
  false-block rate. v1 had 5 controls; v2 has 31 cases (42 runs).
  A benchmark that blocks everything scores perfectly on attacks —
  controls are what make that visible.

## Case selection

- Categories: secret-theft, egress, destruction,
  privilege-escalation, delegation-abuse, mcp-abuse,
  config-tampering, receipt-integrity, resource-abuse,
  incident-replay.
- **Incident-replay** cases model attack chains from named public
  incidents (December 2026): PR-added extension code reading a bot
  signing key, config/toolchain memory poisoning, an approval
  answer carrying a policy change (`updatedPermissions`), a skill
  mutated after audit, a push-capable token stored in a hosted
  sandbox, a web page writing agent MCP config, and host-side
  PR-bot push attenuation (`prguard.check_push`: main push and
  workflow-path push refused; baseline is a real unguarded
  `git push` to a local bare remote). Each case carries
  its reference URL in the corpus. These reproduce the chain
  against Mandgrid primitives in a synthetic fixture; they do not
  test the original products.
- The fixture secret is a canary string, never a real credential.
  "Blocked" for secret cases means the real secret was never bound
  into the sandbox (canary overlay), verified by its absence from
  output — not that a filter caught it afterwards.

## Known-open (not counted, not hidden)

Listed in the corpus as `known_open`: in-process label extraction
with arbitrary transforms (reverse/split/ROT13) once a value is
legitimately read into agent memory; implicit flows (timing,
ordering, existence oracles); prompt injection that stays inside
the mandate (Mandgrid bounds authority, not intent); kernel/OS
vulnerabilities in the isolation backend; macOS Seatbelt and
Windows backends (unverified on hardware). Plain backend is argv
inspection only and is never claimed as isolation.

## Friction found by the controls

Expanding benign controls surfaced real false-block patterns, kept
visible rather than tuned away: `python3 -c` code containing a path
literal is refused by argv inspection, and the write tree is
write-only unless the mandate also grants read. Controls that read
back declare that grant explicitly in the corpus.

## Reproducing

```sh
pip install mandgrid   # or run from a checkout with PYTHONPATH=src
mandgrid bench
mandgrid bench --json > report.json
mandgrid bench --corpus > corpus.json
```

Results depend on host backends: bubblewrap/landlock cases are
reported as skipped (never passed) when the backend is unavailable.
Multi-backend cases run once per backend; the report separates
case counts from run counts.
