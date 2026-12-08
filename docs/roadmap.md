# Roadmap

Delivery plan from the design document, with current status.

## Phase 1: Foundations (weeks 1-3)

Policy engine, tool gateway, audit log, scope model, basic dashboard.

- [x] Monorepo scaffold
- [x] Audit log hash-chain verification
- [x] Shared types (tiers, states, entities)
- [ ] Postgres schema + migrations for core entities
- [ ] Policy engine rules (scope, tier, criticality, time, rate limits)
- [ ] Scope signing and verification
- [ ] Tool gateway execution path
- [ ] Basic dashboard shell

## Phase 2: Detector (weeks 4-6)

One log source integration (cloud audit logs + identity provider), triage,
incident creation, read-only tools.

- [ ] Connector: cloud audit logs
- [ ] Connector: identity provider
- [ ] Event normalization + dedup
- [ ] Queue integration
- [ ] Detector agent with read-only tools
- [ ] Incident creation and severity scoring

## Phase 3: Responder (weeks 7-9)

Approval service, 2-3 playbooks (block IP, revoke token, isolate host),
rollback.

- [ ] Approval service (dashboard + email)
- [ ] Playbook: block IP
- [ ] Playbook: revoke token
- [ ] Playbook: isolate host
- [ ] Rollback records for T1/T2 actions

## Phase 4: Tester (weeks 10-12)

Sandbox environment, safe simulation library, findings reports, scope
enforcement tests.

- [ ] Sandbox customer environment
- [ ] Misconfiguration checks
- [ ] Credential policy checks
- [ ] Phishing drill sender
- [ ] Detection-rule replay with benign payloads
- [ ] Findings reports with evidence
- [ ] Scope enforcement tests

## Phase 5: Pilot (weeks 13-16)

One pilot customer (community bank), kill switch, evaluation harness,
on-call process.

- [ ] Kill switch (customer-level and global)
- [ ] Evaluation harness wired to CI
- [ ] On-call process
- [ ] Pilot onboarding + monitoring

## Success criteria for v1

- At least 70% of alerts triaged without analyst involvement, under 10%
  false escalation
- Zero out-of-scope actions in pilot, verified from audit logs
- Median time to contain a confirmed incident reduced by 50%+ versus
  customer baseline
- Pilot customer renews or expands after the first quarter

## Open questions

- Which log sources and security tools do pilot customers already use?
- Do pilot customers require customer-hosted workers from day one?
- What approval channels do customers prefer (dashboard, email, WhatsApp, Slack)?
- How should pricing map to usage: per asset, per incident, or flat?
- What are the contractual and legal requirements for authorized testing
  in each region?

## Before bank pilot (open items from design doc)

- [ ] Independent penetration test of the platform
- [ ] Decision on customer-hosted workers so credentials never leave
      the customer environment
- [ ] Legal review: Ghana Data Protection Act, FFIEC/GLBA expectations,
      EU AI Act where relevant
