# Progress

Last updated: 2026-12-10

## Current phase

Phase 2: Detector — all issues have PRs; review/merge in progress.
Phase 1: Foundations — complete (all six issues merged).

Phases are milestone-based and defined in `docs/roadmap.md`; each also exists
as a GitHub milestone on this repo.

## Status

| Area | Status | Notes |
| --- | --- | --- |
| Design document | Draft v0.1 | `docs/Warden_ AI Security Agent Platform.pdf` |
| Monorepo scaffold | Done | pnpm workspaces, TS + Python |
| Orchestrator state machine | Done | States + allowed transitions with tests |
| Shared types + scope model | Done | Tiers, incident states, entities, Ed25519-signed scope docs |
| DB schema + RLS | Done | 12 tables, row-level tenant isolation, isolation test passes |
| Policy engine | Done | Deterministic evaluate(): tiers, scope, criticality, rate limits; zero runtime deps |
| Tool gateway | Done | Policy-enforced execution, audit sink, rollback records |
| Audit log | Done | Postgres hash chain, advisory-locked appends, tamper detection, concurrency test |
| Dashboard | Done | Tenant-scoped incidents/timeline, scope create/revoke with signing |
| Job queue | Done | Postgres SKIP LOCKED, retries with backoff, dead-letter, stale reclaim |
| Connectors | Done (PR open) | Cloud-audit + identity-provider normalizers, dedup ingestion, triage enqueue |
| Detector agent | Done (PR open) | Queue consumer, read-only tools via policy API, deterministic rules + Claude mode |
| Trace replay | Done (PR open) | Replays recorded decisions from stored trace; detects tampering |
| Responder agent | Not started | Phase 3 |
| Tester agent | Not started | Phase 4 |
| Evals | Not started | Directory + process docs only |

## Open PRs (as of this update)

- PR #19 — Connectors (#15)
- PR #20 — Detector worker (#16)
- PR #21 — Trace replay (#17), stacked on #20

## Known environment notes

- GitHub Actions cannot run until the account billing lock is lifted
  (jobs fail with "account is locked due to a billing issue"); all checks
  were run locally per PR
- Local Postgres runs on port 5433, Redis on 6380 (5432 was taken by
  another project)
- psycopg binaries are blocked by Windows Application Control; the Python
  side uses pg8000 (pure Python) instead
- Branch-per-issue workflow per ADR-0005

## Next up

- [ ] Review + merge PRs #19, #20, #21
- [ ] Phase 3: Responder — approval service, block IP / revoke token / isolate host playbooks, rollback records, kill switch
- [ ] CI: re-run once billing is fixed to validate the merged green
