# Progress

Last updated: 2026-12-08

## Current phase

Phase 1: Foundations — in progress.

Phases are milestone-based and defined in `docs/roadmap.md`; each also exists
as a GitHub milestone on this repo.

## Status

| Area | Status | Notes |
| --- | --- | --- |
| Design document | Draft v0.1 | `docs/Warden_ AI Security Agent Platform.pdf` |
| Monorepo scaffold | Done | pnpm workspaces, TS + Python, all typechecks pass |
| Orchestrator state machine | Done | States + allowed transitions implemented with tests |
| Shared types | Partial | Tiers, incident states, core entities defined; schemas not finalized |
| Audit log (hash chain) | Partial | Chain verification implemented; storage/write path missing |
| Policy engine | Stub | `evaluate()` interface only; no rules |
| Tool gateway | Stub | Interface only |
| Connectors | Not started | v1 target: cloud audit logs + one identity provider |
| DB schema/migrations | Done | 11 tables via drizzle; row-level security for tenant isolation; isolation test passes |
| Dashboard | Placeholder | Static landing page only |
| Agents (Detector/Tester/Responder) | Not started | Package layout only |
| Evals | Not started | Directory + process docs only |

## Done

- [x] Scaffold monorepo: pnpm workspaces, Next.js app, Python agent workers
- [x] Define shared vocabulary: action tiers T0-T3, incident states, core entities
- [x] Orchestrator state machine with allowed transitions + tests
- [x] Audit log hash-chain verification
- [x] Infra: docker-compose with Postgres and Redis
- [x] Postgres schema + migrations for the eight core entities (issue #1)

## Next up

- [ ] Policy engine rules: scope check, tier check, rate limits, time windows (issue #2)
- [ ] Scope model: signed document format and verification (issue #3)
- [ ] Tool gateway execution path (issue #4)
- [ ] Audit log write path (issue #5)
- [ ] Dashboard shell (issue #6)
- [ ] Queue integration (Postgres-backed or Redis streams) for events and tasks

## Metrics to start tracking (from design doc)

- Mean time to detect and respond
- False positive rate / false escalation rate
- Approval rate and latency
- Policy denials and out-of-scope attempts (target: zero out-of-scope actions)
- Model cost per incident
