# Agent compatibility corpus

Stub-verified for all agents; all 7 additionally live-exercised without credentials 2026-12-29 (see live_scenarios). Live auth unverified for every agent. Machine-readable: `agents.json` (schema `mandgrid-compat/1`).

| Agent | Binaries | Home config copied | API hosts | Known incompatibilities |
|---|---|---|---|---|
| Claude Code | claude | .claude, .claude.json | api.anthropic.com, platform.claude.com, console.anthropic.com | 2 (see agents.json) |
| Codex CLI | codex | .codex | api.openai.com, chatgpt.com, auth.openai.com | 7 (see agents.json) |
| Gemini CLI | gemini | .gemini | generativelanguage.googleapis.com, cloudcode-pa.googleapis.com, oauth2.googleapis.com, aiplatform.googleapis.com | 3 (see agents.json) |
| Cursor CLI | cursor-agent, cursor | .cursor, .config/cursor | api2.cursor.sh, api5.cursor.sh, agent.api5.cursor.sh, repo42.cursor.sh, authenticate.cursor.sh, authenticator.cursor.sh | 3 (see agents.json) |
| Aider | aider | .aider.conf.yml | api.anthropic.com, api.openai.com, generativelanguage.googleapis.com, api.deepseek.com, openrouter.ai | 2 (see agents.json) |
| OpenCode | opencode | .config/opencode, .local/share/opencode | opencode.ai, models.dev, api.anthropic.com, api.openai.com | 3 (see agents.json) |
| Goose | goose | .config/goose, .local/share/goose | api.anthropic.com, api.openai.com, generativelanguage.googleapis.com | 2 (see agents.json) |

Approvals are consolidated into the mandate confirmation: each profile's `approval_off` names the vendor-documented auto-approve switch Mandgrid injects inside the sandbox only (ephemeral config copy / argv / env; never the real home, never on the plain backend). `--keep-approvals` restores the agent's dialogs. Fake-binary verified for all 7; injection into real ephemeral config verified live for claude/codex/opencode, flag/env acceptance verified live for the rest; live prompt behaviour with real auth unverified.

Adding an agent = one profile in `src/mandgrid/agents.py` + regenerate this corpus; `tests/test_compat.py` fails on drift and runs every profile's stub scenario in the sandbox.
