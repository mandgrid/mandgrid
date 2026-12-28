#!/usr/bin/env python3
"""Claude Code PreToolUse hook adapter example.

Reads hook JSON from stdin, verifies the effective action, prints a
Claude-Code-style permission decision. Exit code 2 = step-up/deny in this MVP
so callers can fail closed while testing.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from action_firewall import hook_to_payload, make_receipt, verify_action  # noqa: E402


def main() -> int:
    hook = json.load(sys.stdin)
    payload = hook_to_payload(hook, "claude-code")
    verdict = verify_action(payload)
    receipt = make_receipt(payload, verdict)
    permission = {"allow": "allow", "ask": "ask", "step-up": "ask", "deny": "deny"}[verdict["decision"]]
    print(json.dumps({
        "decision": verdict["decision"],
        "risk_score": verdict["risk_score"],
        "reasons": verdict["reasons"],
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": permission,
            "permissionDecisionReason": "; ".join(r["reason"] for r in verdict["reasons"]),
        },
        "receipt": receipt,
    }, indent=2))
    return 0 if verdict["decision"] in {"allow", "ask"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
