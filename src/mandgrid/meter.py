"""Usage metering: the billing base.

Every receipt carries usage {exec_seconds, tool_calls, verifications}.
The meter aggregates receipts and can persist them as JSONL so usage
survives the process. Pricing is deliberately a parameter, not a
constant: hosted Mandgrid will meter the same three units
(execution-second, tool call, verification) Modal-style.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

UNITS = ("exec_seconds", "tool_calls", "verifications")

# Illustrative hosted rates (USD). Not a price commitment.
DEFAULT_RATES = {"exec_seconds": 0.0001, "tool_calls": 0.0,
                 "verifications": 0.001}


def aggregate(receipts) -> dict:
    totals = {u: 0 for u in UNITS}
    totals["exec_seconds"] = 0.0
    executed = refused = 0
    for r in receipts:
        usage = r.get("usage") or {}
        for u in UNITS:
            totals[u] += usage.get(u, 0)
        if r.get("decision") == "executed":
            executed += 1
        else:
            refused += 1
    totals["exec_seconds"] = round(totals["exec_seconds"], 6)
    totals["executed"] = executed
    totals["refused"] = refused
    return totals


def estimate_cost(totals: dict, rates: dict | None = None) -> float:
    rates = rates or DEFAULT_RATES
    return round(sum(totals.get(u, 0) * rates.get(u, 0) for u in UNITS), 6)


class UsageStore:
    """Append-only JSONL usage log (default: .mandgrid/usage.jsonl)."""

    def __init__(self, path=".mandgrid/usage.jsonl"):
        self.path = Path(path)

    def record(self, receipts, *, session: str = "",
               head: dict | None = None) -> dict:
        totals = aggregate(receipts)
        # Persist the chain commitment (length + head hash) so receipt
        # tail-truncation is detectable against this log later.
        commitment = head or {
            "length": len(receipts),
            "head_hash": receipts[-1]["hash"] if receipts else "0" * 64}
        entry = {"ts": round(time.time(), 3), "session": session,
                 "receipt_length": commitment["length"],
                 "receipt_head_hash": commitment["head_hash"], **totals}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a") as f:
            f.write(json.dumps(entry) + "\n")
        # Persist the receipts themselves (detail is secret-redacted
        # at append time): they are the trace `mandgrid tighten`
        # compiles into a least-privilege mandate. Local only.
        receipts_path = self.path.parent / "receipts.jsonl"
        with receipts_path.open("a") as f:
            for r in receipts:
                f.write(json.dumps(r) + "\n")
        return entry

    def summary(self) -> dict:
        totals = {u: 0 for u in UNITS}
        totals["exec_seconds"] = 0.0
        sessions = executed = refused = 0
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                if not line.strip():
                    continue
                e = json.loads(line)
                sessions += 1
                for u in UNITS:
                    totals[u] += e.get(u, 0)
                executed += e.get("executed", 0)
                refused += e.get("refused", 0)
        totals["exec_seconds"] = round(totals["exec_seconds"], 6)
        return {**totals, "sessions": sessions, "executed": executed,
                "refused": refused,
                "estimated_cost_usd": estimate_cost(totals)}
