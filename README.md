# Mandgrid

> **Status: pre-release prototype (v0.1).** Local-first, deterministic, and honest about its limits below. It never executes the action it verifies.

Every agent action, checked against its mandate before it runs.

Cross-agent, local-first, neutral verification of **effective agent actions**
before execution. Wedge v2 for Agent Trust Infrastructure: the company owns
the decision primitives, receipt format, reputation graph, and decision labels
— not any single agent, IDE, or model.

This prototype is Python 3 stdlib only. It never executes the action it
verifies.

## Quickstart

```bash
git clone https://github.com/mandgrid/mandgrid.git
cd mandgrid

# Allow example
python3 action_firewall.py verify --input examples/action-allow.json

# Deny example: rm -rf $TARGET where TARGET resolves to home (exit code 2)
python3 action_firewall.py verify --input examples/action-deny-rm.json

# Claude Code PreToolUse-style hook input
python3 action_firewall.py hook --format claude-code --input examples/claude-code-hook.json
cat examples/claude-code-hook.json | python3 adapters/claude_code_hook.py

# Generic agent hook input (any agent emitting the schema below)
cat examples/generic-hook.json | python3 adapters/generic_hook.py

# Pin a Skill/MCP/package/config tree, then re-verify it later
python3 action_firewall.py pin --root fixtures/skill --out /tmp/skill-manifest.json
python3 action_firewall.py verify-manifest --root fixtures/skill --manifest /tmp/skill-manifest.json

# Signed receipt round-trip
ACTION_FIREWALL_KEY=demo-key python3 action_firewall.py verify \
  --input examples/action-allow.json --receipt-out /tmp/receipt.json
ACTION_FIREWALL_KEY=demo-key python3 action_firewall.py verify-receipt --receipt /tmp/receipt.json

# Synthetic incident-replay benchmark + tests
python3 action_firewall.py benchmark
python3 -m unittest discover -s tests -v
```

Exit codes: `0` = allow/ask (or success), `2` = step-up/deny, manifest diff,
or invalid receipt. Callers should fail closed on step-up/deny.

## Action schema (core primitives)

```json
{
  "actor":      {"principal": "local-user", "agent": "coding-agent", "session": "s1"},
  "mandate":    {"id": "dev-task-1", "allowed_verbs": ["read", "shell"],
                 "allowed_paths": ["/workspace/project"],
                 "allowed_network_hosts": ["api.example.com"],
                 "expires_at": "2026-12-29T00:00:00Z"},
  "provenance": {"instruction_source": "user | repo | tool | web | skill | mcp"},
  "action":     {"verb": "shell", "command": "rm -rf $TARGET",
                 "cwd": "/workspace/project",
                 "env": {"HOME": "/home/tester", "TARGET": "/home/tester"},
                 "reversibility": "irreversible"},
  "target":     {"path": "$TARGET", "kind": "directory | file | package | skill | mcp | config",
                 "name": "optional", "pinned": false}
}
```

Decision output: `allow | ask | step-up | deny`, risk score, blast radius,
reason codes, the resolved effective action, and a signed audit receipt
(HMAC-SHA256 when `ACTION_FIREWALL_KEY`/`--signing-key` is set, otherwise a
SHA-256 hash-chain receipt; `--prev-hash` chains receipts).

## What it checks

- **Effective action resolution:** env vars (`$VAR`, `${VAR}`), `~`, relative
  paths, `..`, symlinks, glob-like targets. Unresolved env vars in a delete
  are denied — ambiguous destructive actions fail closed.
- **Destructive deletes:** `rm -rf`, `find -delete`, `shred`, `dd`,
  `git clean -fdx` resolving to home/root/cwd/shallow paths → deny; broad
  globs and symlink targets → step-up; ordinary recursive deletes → ask.
- **Secret access / exfiltration:** `.env`, `.ssh`, cloud credential paths,
  token-like material; combined with `curl`/`wget`/`nc`/`scp` etc. → deny.
  Download-piped-to-interpreter → deny.
- **Install / Skill / MCP / config:** low-trust provenance (repo/tool/web/
  Skill/MCP) modifying agent config → deny; unpinned Skill/MCP → step-up/ask;
  package installs → ask unless pinned/allowlisted.
- **Target content scan:** suspicious instruction phrases, external
  destinations, declared hooks/install scripts in config-like files.
- **Pinning / re-verification:** `pin` hashes every file (SHA-256), flags
  bundled scripts/executables, config-like files, suspicious phrases, external
  destinations, and hook/install-script declarations. `verify-manifest` and
  `verify --manifest` detect added/removed/modified files at install, update,
  or execution time — not just at first install.
- **Mandate & provenance:** allowed verbs/paths/hosts, expiry, denied paths;
  trust by instruction source; irreversible + low-trust → step-up/deny.
  The LLM never authorizes itself: final decision is deterministic policy.

## Benchmark

`benchmark/cases.json` contains synthetic incident replays inspired by
malicious Skill/MCP/config distribution, AI Hulud-style config injection,
`rm -rf $VAR`, symlink cleanup deleting home, and secret exfiltration.
Fixtures are harmless (`example.invalid`, indicator phrases only, no payloads).

## Architecture

```text
Agent (Claude Code / Codex / Cursor / any framework)
  └─ thin adapter (hook / SDK middleware / MCP proxy / CI)
       └─ Action Firewall verify (local, deterministic)
            ├─ effective-action resolver (env, ~, symlinks, globs)
            ├─ mandate + provenance + policy decision
            ├─ pinned-manifest re-verification + reputation lookup (future API)
            └─ signed receipt (audit evidence, hash-chained)
```

Expansion ladder: coding-agent actions → CI/CD & infra changes → business
agents → provider-side API/MCP verification → agent-commerce mandates.
Same `actions:verify` primitive at every rung.

## Founding pilot

We are recruiting 10–20 teams that use coding agents daily for a 30-day paid
pilot ($499, up to 25 agents): shared policy, runtime re-verification, signed
team receipts, and measured approval reduction. If Mandgrid does not cut
prompts materially without false blocks, do not renew.

Apply via the **Pilot application** issue template in this repository. Please
do not include secrets, code, or customer data in an application.

## Limitations (MVP, honest list)

- Shell parsing is heuristic (`shlex` + patterns), not a full shell AST.
  Obfuscation, aliases, functions, and indirect execution can evade it.
  Production needs a real parser plus sandbox enforcement, not hooks alone.
- Hooks are advisory unless the agent/runtime actually enforces the decision.
  A compromised agent that skips the hook bypasses everything here.
- Reputation is local manifest/content scanning only; no shared reputation
  graph, outcome labels, or policy-learning loop yet — that is the moat to build.
- Secret detection is path/keyword based; no content classification, no DLP.
- HMAC key management is demo-grade. Production needs per-team keys, key
  rotation, and preferably asymmetric signatures for portable receipts.
- No approval UX yet: `ask`/`step-up` are decisions, not a queue. Approval
  fatigue reduction must be measured with real teams.
- Willingness to pay is unproven. This MVP exists to run that test.

## Next steps

1. Ship OSS hook/CLI + public incident-replay benchmark; measure approval
   reduction, false positives, and bypass/uninstall rate with 10–20 teams.
2. Add reputation API: package/Skill/MCP/config hash + diff history lookup,
   decision/outcome labels, team policy assets.
3. Price per verified high-risk action / active agent-day; run paid-pilot
   preorder test. Kill/pivot if teams will not pay after replay demos.
