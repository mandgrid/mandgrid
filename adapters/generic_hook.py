#!/usr/bin/env python3
"""Generic agent hook adapter example.

Any agent that can emit the Action Firewall JSON schema (Actor, Mandate,
Provenance, Action, Target) can pipe it here before executing a tool call.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from action_firewall import make_receipt, verify_action  # noqa: E402


def main() -> int:
    payload = json.load(sys.stdin)
    verdict = verify_action(payload)
    receipt = make_receipt(payload, verdict)
    print(json.dumps({"verdict": verdict, "receipt": receipt}, indent=2))
    return 0 if verdict["decision"] in {"allow", "ask"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
