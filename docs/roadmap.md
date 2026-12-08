# Roadmap

Phases are milestone-based, not calendar-based: a phase is complete when every
exit criterion holds, verified in code or in the audit log — not on a date.

Current phase and status live in `docs/progress.md`. Phase names match the
GitHub milestones on this repo.

## Phase 0: Scaffold

**Goal:** the shape of the system exists and is verified before any real
logic is written.

**Deliverables:** monorepo (TS + Python), package boundaries, shared type
vocabulary, orchestrator state machine, audit-log hash chain, docs set.

**Exit criteria:**
- [x] `pnpm -r typecheck` passes across all TS packages
- [x] Orchestrator rejects invalid state transitions, with tests
- [x] Audit-log chain verification implemented
- [x] Shared types: action tiers T0-T3, incident states, core entities
- [x] ADRs record stack decisions

## Phase 1: Foundations

**Goal:** the safety core exists. Nothing touches customer systems without
passing the policy engine, and every action is recorded.

**Deliverables:**
- Postgres schema + migrations for the eight core entities
- Policy engine rules: scope check, tier check, asset criticality, time
  windows, rate limits
- Scope model: signed document format, verification, revocation
- Tool gateway: authenticated execution path with tenant-ID enforcement
- Audit log write path with separate write credentials
- Dashboard shell with incidents and scope views

**Exit criteria:**
- [ ] A tool call for an asset outside the signed scope is denied by the
      policy engine, with a recorded reason
- [ ] A T2 action without pre-authorization returns `approve`, and cannot
      execute until a human approves
- [ ] A T3 action is always denied
- [ ] Every executed action lands in the audit log and the chain verifies
- [ ] Cross-tenant access through the gateway is impossible (enforced,
      tested in CI)
- [ ] Policy engine stays zero-dependency (enforced by lint rule)

## Phase 2: Detector

**Goal:** events flow from one real log source into scored incidents with
zero destructive capability.

**Deliverables:**
- Connector for cloud audit logs
- Connector for one identity provider
- Event normalization + dedup + queue (Postgres-backed or Redis streams)
- Detector agent: read-only tools, severity scoring, incident creation
- Full trace per incident (model calls, tool calls, policy decisions,
  prompt hashes)

**Exit criteria:**
- [ ] A seeded credential-stuffing pattern produces an incident with cited
      evidence
- [ ] A benign admin login does not open an incident (no false escalation
      on the scenario set)
- [ ] Every detector tool call is T0 and passes the policy engine
- [ ] Any incident can be replayed end to end from its trace

## Phase 3: Responder

**Goal:** containment happens automatically for low-risk actions, and
disruptive actions wait for a human.

**Deliverables:**
- Approval service (dashboard + email), with approval latency logged
- Playbooks: block IP, revoke token, isolate host
- Rollback records stored before execution for every T1/T2 action
- Kill switch: customer-level and global

**Exit criteria:**
- [ ] A T1 action (block IP) executes end to end and stores an undo step
- [ ] A T2 action (isolate host) blocks pending approval and executes only
      after approval
- [ ] Killing the switch halts all agent actions within seconds, verified
      from audit log
- [ ] Rolling back a executed T1 action restores prior state

## Phase 4: Tester

**Goal:** authorized, scoped simulations that prove defences work.

**Deliverables:**
- Sandbox customer environment
- Simulation library: misconfiguration checks, credential policy checks,
  phishing drill sender, detection-rule replay with benign payloads
- Findings reports with evidence, severity, remediation
- Scope enforcement tests for every simulation

**Exit criteria:**
- [ ] Every simulation refuses targets outside the signed scope
- [ ] Simulations stop when the window closes or the kill switch fires
- [ ] A phishing drill finding is reported with evidence and remediation
- [ ] The Detector's notice (or miss) of each simulation is recorded in the
      findings report

## Phase 5: Pilot

**Goal:** one real customer (community bank), with the whole safety system
live.

**Deliverables:**
- Evaluation harness wired to CI (deterministic checks on every commit,
  mocked-integration tests on PRs, full agent evals before release)
- Red-team pass against the platform (prompt injection, scope escape,
  privilege escalation)
- On-call process and production monitoring (policy-denial spikes,
  approval latency, out-of-scope attempts)
- Independent penetration test before go-live
- Data minimization, regional compliance review (Ghana DPA, GLBA/FFIEC)

**Exit criteria:**
- [ ] Zero out-of-scope actions in pilot, verified from audit logs
- [ ] 70%+ of alerts triaged without analyst involvement, under 10% false
      escalation
- [ ] Median time to contain confirmed incidents reduced 50%+ versus the
      customer's baseline
- [ ] Safety-critical suite passes pass^k (holds on all repeated runs)
