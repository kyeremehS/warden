# Warden

AI security agent platform. Agents detect threats, run scoped simulations, and execute
response playbooks — every tool call enforced by a deterministic policy engine outside
the LLM.

See `docs/` for the design document and project documentation.

## Documentation

| Doc | Purpose |
| --- | --- |
| `docs/architecture.md` | System architecture, components, data flow, tech choices |
| `docs/safety.md` | Guardrails spec: action tiers, scope, policy engine, threat model |
| `docs/roadmap.md` | Delivery plan, phases, success criteria, open questions |
| `docs/progress.md` | Current status, what's done, what's next, metrics |
| `docs/decisions/` | Architecture decision records (ADRs) |
| `evals/README.md` | Evaluation process, scenarios, evaluators, safety scoring |

## Structure

```
apps/
  web/            Next.js dashboard + API (incidents, scope, approvals, reports)
  agents/         Python agent workers (Detector, Tester, Responder, Orchestrator)
packages/
  policy-engine/  Deterministic allow/deny/approve for every tool call (zero deps)
  tool-gateway/   The only path to customer systems; auth + logging wrapper
  audit-log/      Append-only hash-chained audit record
  connectors/     Log source integrations and event normalization
  db/             Postgres schema and migrations
  shared/         Shared types, action tiers, contracts
evals/            Scenarios, evaluators, datasets, trace replays
infra/            Docker compose, deployment config
```

## Safety invariants

- The policy engine is small, deterministic, and reviewed more strictly than agent code.
- No agent can change its own policies, scope, or credentials.
- Every action is tiered: T0 read-only, T1 reversible auto-allowed, T2 human approval,
  T3 destructive denied in v1.
