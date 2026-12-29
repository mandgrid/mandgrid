"""Opt-in, local-only funnel telemetry + 14-day pricing experiment.

Willingness to pay is unproven. This module is the measuring
instrument prepared *before* publication so the first 14 days can
judge the price hypothesis instead of producing anecdotes
(docs/PRICING-EXPERIMENT.md).

Privacy contract, enforced by construction:
- OFF by default. Nothing is recorded until the user explicitly
  runs `mandgrid telemetry on` (consent file). `MANDGRID_TELEMETRY=0`
  is a kill switch that overrides consent.
- Local only. There is no network sender in this module and no
  endpoint to send to; events accumulate in a local JSONL file the
  user can inspect (`mandgrid telemetry export`) or delete
  (`mandgrid telemetry off` removes consent, id, and events).
- No personal data, no free text. Events are an allowlist; fields
  are an allowlist of enums and coarse buckets. Paths, hostnames,
  command lines, mandate contents, workspace names, and usernames
  are rejected, not redacted-after-the-fact.
- The anonymous install id is a random UUID minted at opt-in,
  stored only locally, used solely to deduplicate funnel stages.
  Timestamps are coarsened to the day.

Hosted-side stages (signup, card, first charge, churn) are not
telemetry: they are billing facts the hosted meter already knows.
`hosted_funnel_counts` derives aggregate counts from billing
records; `evaluate_funnel` applies the pre-registered kill/go
criteria so the decision rule cannot drift after seeing data.
"""

from __future__ import annotations

import json
import os
import platform
import uuid
from datetime import date
from pathlib import Path

# --- Price hypothesis: single source of truth for the experiment ---
# cli.py / hosted.py / provider.py carry the same numbers; a test
# asserts they cannot drift apart.
HOSTED_RATE_PER_AGENT_HOUR_USD = 0.35
FREE_CREDIT_USD = 30.0
DEFAULT_BUDGET_CAP_USD = 50.0
PROVIDER_VERIFICATION_USD = 0.005
# Card is required at hosted signup, no charge until the free
# credit is exhausted: card registration, not first charge, is the
# primary willingness-to-pay signal inside a 14-day window
# ($30 credit = ~85 agent-hours, most users will not exhaust it).
CARD_REQUIRED_AT_SIGNUP = True

EVENTS = frozenset({
    "demo_completed",       # saw the 60-second value
    "first_run",            # activation: wrapped a real command/agent
    "run_completed",        # repeat use
    "usage_viewed",         # saw the hosted-equivalent price
    "hosted_apply_viewed",  # saw price + apply path (login command)
    "hosted_signup",        # hosted-side (billing fact)
    "card_registered",      # hosted-side: primary WTP signal
    "first_charge",         # hosted-side: due > 0 actually paid
    "churned",              # hosted-side: cancelled / card removed
    "provider_apply",       # provider-side interest at $0.005
})

_BACKENDS = frozenset({"bubblewrap", "landlock", "seatbelt", "plain",
                       "vm", "windows", "hosted", "unknown"})
_AGENT_KINDS = frozenset({"claude", "codex", "gemini", "cursor",
                          "aider", "opencode", "goose", "other",
                          "none"})
_OS_FAMILIES = frozenset({"linux", "darwin", "windows", "other"})
_BUCKETS = frozenset({"0", "1", "2-5", "6-20", "21-100", "100+"})
_FIELDS = frozenset({"event", "day", "install_id", "version",
                     "os_family", "backend", "agent_kind",
                     "sessions_bucket", "exec_hours_bucket"})


def bucket(n: float) -> str:
    """Coarse count bucket; exact usage never leaves the machine."""
    if n <= 0:
        return "0"
    if n <= 1:
        return "1"
    if n <= 5:
        return "2-5"
    if n <= 20:
        return "6-20"
    if n <= 100:
        return "21-100"
    return "100+"


def agent_kind(command0: str | None) -> str:
    """Map a wrapped binary to a coarse kind; never record the path."""
    if not command0:
        return "none"
    base = Path(command0).name.lower()
    for kind in ("claude", "codex", "gemini", "aider", "opencode",
                 "goose"):
        if base.startswith(kind):
            return kind
    if base.startswith("cursor"):
        return "cursor"
    return "other"


def _os_family() -> str:
    s = platform.system().lower()
    return s if s in _OS_FAMILIES else "other"


def validate_event(ev: dict) -> dict:
    """Return a clean event or raise ValueError. Allowlist only."""
    if not isinstance(ev, dict):
        raise ValueError("event must be an object")
    unknown = set(ev) - _FIELDS
    if unknown:
        raise ValueError(f"telemetry fields not allowed: {sorted(unknown)}")
    if ev.get("event") not in EVENTS:
        raise ValueError(f"unknown telemetry event: {ev.get('event')!r}")
    for key, allowed in (("backend", _BACKENDS),
                         ("agent_kind", _AGENT_KINDS),
                         ("os_family", _OS_FAMILIES),
                         ("sessions_bucket", _BUCKETS),
                         ("exec_hours_bucket", _BUCKETS)):
        if key in ev and ev[key] not in allowed:
            raise ValueError(f"telemetry {key} not allowed: {ev[key]!r}")
    day = ev.get("day", "")
    try:
        date.fromisoformat(day)
    except (TypeError, ValueError):
        raise ValueError("telemetry day must be YYYY-MM-DD") from None
    if len(day) != 10:
        raise ValueError("telemetry day must be coarsened to a day")
    return dict(ev)


class TelemetryStore:
    """Local JSONL event store gated by an explicit consent file.

    Layout under `root` (default ~/.mandgrid):
      telemetry-consent.json  {install_id, consented_day}
      telemetry.jsonl         one validated event per line
    """

    def __init__(self, root=None):
        self.root = Path(root) if root else Path.home() / ".mandgrid"
        self.consent_path = self.root / "telemetry-consent.json"
        self.events_path = self.root / "telemetry.jsonl"

    # -- consent ---------------------------------------------------
    def consented(self) -> bool:
        if os.environ.get("MANDGRID_TELEMETRY") == "0":
            return False
        return self.consent_path.exists()

    def enable(self) -> str:
        """Explicit opt-in. Returns the anonymous install id."""
        self.root.mkdir(parents=True, exist_ok=True)
        if self.consent_path.exists():
            return json.loads(
                self.consent_path.read_text())["install_id"]
        install_id = uuid.uuid4().hex
        self.consent_path.write_text(json.dumps({
            "install_id": install_id,
            "consented_day": date.today().isoformat(),
            "scope": "anonymous funnel events, local only, "
                     "no paths/hosts/commands/personal data",
        }, indent=2) + "\n")
        return install_id

    def disable(self) -> None:
        """Opt out and delete id + events. Nothing is retained."""
        for p in (self.consent_path, self.events_path):
            try:
                p.unlink()
            except FileNotFoundError:
                pass

    def install_id(self) -> str | None:
        if not self.consented():
            return None
        try:
            return json.loads(
                self.consent_path.read_text())["install_id"]
        except (OSError, ValueError, KeyError):
            return None

    # -- recording -------------------------------------------------
    def record(self, event: str, *, backend: str = "unknown",
               command0: str | None = None,
               sessions: float | None = None,
               exec_hours: float | None = None) -> bool:
        """Record one event iff consented. Returns whether recorded.

        Never raises into the caller's command path: telemetry must
        not break the product it measures.
        """
        try:
            install_id = self.install_id()
            if install_id is None:
                return False
            from . import __version__
            ev = {"event": event,
                  "day": date.today().isoformat(),
                  "install_id": install_id,
                  "version": __version__,
                  "os_family": _os_family(),
                  "backend": backend if backend in _BACKENDS
                  else "unknown",
                  "agent_kind": agent_kind(command0)}
            if sessions is not None:
                ev["sessions_bucket"] = bucket(sessions)
            if exec_hours is not None:
                ev["exec_hours_bucket"] = bucket(exec_hours)
            validate_event(ev)
            self.root.mkdir(parents=True, exist_ok=True)
            with self.events_path.open("a") as f:
                f.write(json.dumps(ev, sort_keys=True) + "\n")
            return True
        except Exception:
            return False

    def events(self) -> list[dict]:
        if not self.events_path.exists():
            return []
        out = []
        for line in self.events_path.read_text().splitlines():
            if line.strip():
                out.append(validate_event(json.loads(line)))
        return out

    def export(self) -> str:
        """Exactly what would ever be shared, for user inspection."""
        return "".join(json.dumps(ev, sort_keys=True) + "\n"
                       for ev in self.events())


def record_event(event: str, **kw) -> bool:
    """CLI hook: best-effort, consent-gated, silent when off."""
    return TelemetryStore().record(event, **kw)


# --- Hosted-side funnel (billing facts, not telemetry) ------------

def hosted_funnel_counts(accounts: list[dict]) -> dict:
    """Aggregate counts from hosted billing records.

    Each account dict: {signed_up: bool, card_registered: bool,
    paid_usd: float, churned: bool}. Only counts leave this
    function; account identity never does.
    """
    return {
        "hosted_signup": sum(1 for a in accounts if a.get("signed_up")),
        "card_registered": sum(
            1 for a in accounts if a.get("card_registered")),
        "first_charge": sum(
            1 for a in accounts if (a.get("paid_usd") or 0) > 0),
        "churned": sum(1 for a in accounts if a.get("churned")),
    }


# --- Pre-registered 14-day decision rule --------------------------
# Registered before publication (docs/PRICING-EXPERIMENT.md).
# Rates need a floor sample; below it the verdict is "inconclusive:
# distribution", never "no willingness to pay".

MIN_ACTIVATIONS = 100        # first_run installs to judge rates
GO_APPLY_RATE = 0.05         # hosted_apply_viewed->signup intent
GO_CARD_RATE = 0.30          # of signups, card registered
GO_CARDS = 10                # absolute card registrations
KILL_APPLY_RATE = 0.01
KILL_CARD_RATE = 0.10
KILL_CHURN_RATE = 0.50       # of card holders, gone before charge


def evaluate_funnel(counts: dict) -> dict:
    """Judge day-14 funnel counts. Pure function, no I/O.

    counts keys: demo_completed, first_run, repeat_run (installs
    with a run on a later day), hosted_signup, card_registered,
    first_charge, churned, provider_apply. Missing keys count 0.
    """
    c = {k: int(counts.get(k, 0)) for k in (
        "demo_completed", "first_run", "repeat_run", "hosted_signup",
        "card_registered", "first_charge", "churned",
        "provider_apply")}
    reasons = []
    if c["first_run"] < MIN_ACTIVATIONS:
        return {"verdict": "inconclusive_distribution",
                "counts": c,
                "reasons": [
                    f"first_run={c['first_run']} < {MIN_ACTIVATIONS}: "
                    "sample too small to judge willingness to pay; "
                    "the problem is distribution/activation, fix "
                    "that before touching price"]}
    apply_rate = c["hosted_signup"] / c["first_run"]
    card_rate = (c["card_registered"] / c["hosted_signup"]
                 if c["hosted_signup"] else 0.0)
    churn_rate = (c["churned"] / c["card_registered"]
                  if c["card_registered"] else 0.0)
    demo_to_run = (c["first_run"] / c["demo_completed"]
                   if c["demo_completed"] else None)
    metrics = {"apply_rate": round(apply_rate, 4),
               "card_rate": round(card_rate, 4),
               "churn_rate": round(churn_rate, 4),
               "demo_to_run": (round(demo_to_run, 4)
                               if demo_to_run is not None else None)}
    if churn_rate > KILL_CHURN_RATE and c["card_registered"] >= 10:
        reasons.append(
            f"churn {churn_rate:.0%} of card holders before first "
            "charge: value does not survive contact with billing")
        return {"verdict": "kill_or_pivot", "counts": c,
                "metrics": metrics, "reasons": reasons}
    if apply_rate < KILL_APPLY_RATE or card_rate < KILL_CARD_RATE:
        reasons.append(
            f"apply_rate={apply_rate:.1%} card_rate={card_rate:.0%}: "
            "activated users will not register a card at "
            f"${HOSTED_RATE_PER_AGENT_HOUR_USD}/agent-hour after "
            f"${FREE_CREDIT_USD:.0f} credit — price/persona wrong, "
            "do not build hosted scale on this hypothesis")
        return {"verdict": "kill_or_pivot", "counts": c,
                "metrics": metrics, "reasons": reasons}
    if (apply_rate >= GO_APPLY_RATE and card_rate >= GO_CARD_RATE
            and c["card_registered"] >= GO_CARDS):
        reasons.append(
            f"apply_rate={apply_rate:.1%} card_rate={card_rate:.0%} "
            f"cards={c['card_registered']}: willingness to pay "
            "demonstrated at the stated price; build hosted for "
            "real, keep measuring first_charge/churn to day 45")
        return {"verdict": "go", "counts": c, "metrics": metrics,
                "reasons": reasons}
    reasons.append(
        f"apply_rate={apply_rate:.1%} card_rate={card_rate:.0%} "
        f"cards={c['card_registered']}: between kill and go — "
        "extend 14 more days, interview card holders via the "
        "apply form's optional contact, change one variable "
        "(price anchor or persona), not both")
    return {"verdict": "extend", "counts": c, "metrics": metrics,
            "reasons": reasons}
