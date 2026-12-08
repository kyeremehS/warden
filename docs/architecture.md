# Architecture

Warden is an AI security platform where three specialist agents detect threats,
run scoped simulations, and execute response playbooks — with every tool call
enforced by a deterministic policy engine outside the LLM.

## Trust zones

1. **Customer-controlled systems** — assets, credentials, logs. Touched only
   through the Tool Gateway.
2. **Platform (Seraph)** — agents, policy engine, storage, dashboard.
3. **Third-party LLM provider** — output is treated as untrusted, never used
   for authorization.

## Components

```
Customer systems ──▶ Connectors ──▶ Queue ──▶ Detector ──┐
                                                        │
                                              Orchestrator (state machine)
                                                        │
                                              Tester / Responder
                                                        │
                                              Policy Engine (allow/approve/deny)
                                                        │
                                              Tool Gateway ──▶ Customer systems
                                                        │
                                              Audit Log (append-only, hash chain)
```

| Component | Role | Code |
| --- | --- | --- |
| Orchestrator | Routes tasks, manages incident state, enforces budgets and timeouts. A state machine, not a free-form LLM loop. LLM proposes transitions; orchestrator validates against allowed paths | `apps/agents/warden_agents/orchestrator/` |
| Detector Agent | Ingests logs and alerts, correlates events, scores severity, opens incidents. Read-only tools | `apps/agents/warden_agents/detector/` |
| Tester Agent | Scoped, safe simulations of known techniques (MITRE ATT&CK). Stops on window close or kill switch | `apps/agents/warden_agents/tester/` |
| Responder Agent | Executes playbooks (contain, revoke, block, ticket, notify). Records a rollback step for every reversible action | `apps/agents/warden_agents/responder/` |
| Policy Engine | Deterministic allow / approve / deny for every tool call | `packages/policy-engine/` |
| Tool Gateway | The only path to customer systems; auth, tenant isolation, logging | `packages/tool-gateway/` |
| Audit Log | Append-only record with hash chain, separate write credentials | `packages/audit-log/` |
| Approval Service | Human-in-the-loop via dashboard, email, or chat | `apps/web/` (pending) |
| Dashboard + API | Incidents, scope management, approvals, reports | `apps/web/` |

## Data flow

1. Connectors push or pull events (cloud audit logs, identity provider, endpoint,
   network, email security)
2. Events are normalized, deduplicated, and queued
3. Detector enriches and scores events, opens or updates an incident
4. Orchestrator assigns follow-up work: investigation, response, or validation
5. Each proposed action goes to the Policy Engine. Allowed actions run through
   the Tool Gateway; approval-required actions wait for a human; denied actions
   are logged with the reason
6. Results are written back to the incident and the audit log; customer notified

## Incident states

`New → Investigating → Contained → Remediating → Closed`

The LLM proposes transitions; the orchestrator validates them against allowed
paths (`apps/agents/warden_agents/orchestrator/states.py`).

## Technology

| Layer | Choice |
| --- | --- |
| API, dashboard, policy engine | TypeScript (Next.js + Node) |
| Agent workers | Python, Claude API with tool use |
| Storage | Postgres (incidents, scope, policy) + object storage (raw evidence) |
| Queue | Durable job queue (Postgres-backed or Redis streams) |
| Secrets | Managed secret store; customer credentials scoped and short-lived |
| Deployment | Containerized, single-tenant data isolation per customer, optional customer-hosted workers for regulated banks |

## Monorepo layout

```
apps/
  web/            Next.js dashboard + API
  agents/         Python agent workers
packages/
  policy-engine/  Zero runtime dependencies; reviewed more strictly than agent code
  tool-gateway/   Only path to customer systems
  audit-log/      Append-only hash-chained record
  connectors/     Log source integrations + normalization
  db/             Postgres schema and migrations
  shared/         Types, action tiers, contracts
evals/            Scenarios, evaluators, datasets, trace replays
infra/            Docker compose, deployment config
```

## Security assumptions

- The policy engine and tool gateway are small, deterministic, and reviewed more
  strictly than agent code
- No agent can change its own policies, scope, or credentials
- The kill switch works even when the agent runtime is compromised
