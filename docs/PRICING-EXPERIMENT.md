# Pricing experiment: 14 days from publication to a verdict

Status: pre-registered before publication. Hosted is **not live**;
every price below is a stated hypothesis. The point of writing the
decision rule now is that it cannot drift after the data arrives.
Implementation: `src/mandgrid/telemetry.py` (`evaluate_funnel`
encodes exactly the thresholds in §4; a test keeps them in sync).

## 1. Hypotheses under test

| Offer | Price | Billing shape |
|---|---|---|
| Hosted execution | **$0.35 / agent-hour** | per-second, $30/month free credit, $50/month budget cap by default, no seats, no base fee |
| Provider verification | **$0.005 / verification** | per request verified against a mandate |
| Local substrate | Free, unlimited | Apache-2.0; the distribution channel, not the product |

Hosted signup requires a card; nothing is charged until the free
credit is exhausted. Rationale: $30 of credit is ~85 agent-hours,
so almost nobody reaches a first charge inside 14 days. **Card
registration at a stated price is therefore the primary
willingness-to-pay signal**; first charge and churn are judged at
day 45. A waitlist signup is explicitly *not* a signal — every
apply surface shows the price before the form.

No A/B price split in the first 14 days: expected traffic is too
small to power two arms, and a single stated price is itself the
anchor being tested. One variable changes per extension (§4).

## 2. Funnel and instrumentation

Self-serve only; no sales calls, no outreach. Stages:

1. **demo_completed** — `mandgrid demo` finished. Value seen.
2. **first_run** — first `mandgrid run` with an inferred mandate
   accepted. This is *activation*; all rates denominator on it.
3. **repeat_run** — a run on a later day than first_run (retention
   proxy inside the window).
4. **usage_viewed** — `mandgrid usage` showed the hosted-equivalent
   price for their own local usage.
5. **hosted_apply_viewed** — price + apply path shown (`login`,
   landing pricing section).
6. **hosted_signup** — account created at the stated price.
7. **card_registered** — card on file. Primary WTP signal.
8. **first_charge** — due > $0 actually paid (day-45 metric).
9. **churned** — cancelled / card removed before first charge.
10. **provider_apply** — API/MCP provider applies at $0.005.

Local stages (1–5) are measured by opt-in telemetry only:
default OFF, explicit `mandgrid telemetry on`, local JSONL, no
network sender exists, allowlisted enum/bucket fields, day-coarsened
timestamps, no paths/hosts/commands/personal data, deletable with
`mandgrid telemetry off`. Expect opt-in bias: telemetry rates are
*relative* funnel shape, while hosted stages (6–9) are billing
facts and carry the decision. PyPI download counts are a weak
top-of-funnel proxy (mirrors/CI inflate them) and never a verdict
input.

Hosted stages come from the billing meter (`hosted_funnel_counts`
over account records: signed_up / card_registered / paid_usd /
churned). Since iteration 30 the control-plane prototype records
signup/card/first-charge/churn timestamps server-side and persists
tenant state across restart; payment settlement is still mock and
identity is asserted, not OAuth-verified (hosted/DEPLOY.md).

## 3. Persona read

The experiment is aimed at the platform/infra engineer who runs
agents in production and owns the blast radius, reached through
the individual developer who wraps a coding agent first. Security
teams are not a stage in this funnel (no-sales constraint); if
they arrive, they arrive via developers. Provider verification is
a second, later funnel: `provider_apply` is counted from day 1
but judged only as a leading indicator (≥3 applies = worth
building the public verifier; 0 is expected while agent-side
volume is small and is not a kill signal).

## 4. Decision rule (day 14)

Encoded in `evaluate_funnel`; thresholds:

- **Inconclusive (distribution)** — `first_run < 100`. Sample too
  small to judge willingness to pay. Fix distribution/activation;
  do not touch price, do not claim "nobody will pay".
- **Kill or pivot** — with `first_run ≥ 100`: signup rate
  (`hosted_signup / first_run`) < 1%, **or** card rate
  (`card_registered / hosted_signup`) < 10%, **or** churn > 50%
  of ≥10 card holders before first charge. Activated users will
  not register a card at $0.35 after $30 credit: price or persona
  is wrong. Do not build hosted scale on this hypothesis; pivot
  the offer (e.g. CI/parallel execution as the paid shape) or the
  persona, and re-register a new experiment.
- **Go** — signup rate ≥ 5%, card rate ≥ 30%, and ≥10 card
  registrations. Willingness to pay demonstrated at the stated
  price: build hosted for real (microVM, payments, terms), keep
  measuring first_charge/churn to day 45 before scaling spend.
- **Extend** — anything between: 14 more days, change exactly one
  variable (price anchor *or* persona emphasis), interview card
  holders via the apply form's optional contact field.

Secondary readings, reported but not verdicts: demo→first_run
conversion (onboarding friction), repeat_run / first_run
(retention), usage_viewed → apply_viewed (price exposure),
provider_apply count, agent_kind/backend mix (where compatibility
investment pays).

## 5. What this cannot prove

- Opt-in telemetry undercounts and self-selects; absolute local
  counts are floors, not totals.
- Card registration proves willingness to *start* paying, not
  retention or expansion; that is the day-45 first_charge/churn
  read, and the $100M-ARR question still needs the provider and
  commerce layers — hosted execution alone does not reach it.
- 14 days measures launch-spike demand (HN etc.), not steady-state
  acquisition. A "go" authorizes building hosted, not a forecast.
