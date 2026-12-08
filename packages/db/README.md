# DB

Postgres schema and migrations for the core entities:

- Customer (tenant, region, compliance profile)
- Asset (type, owner, criticality, in-scope flag)
- Scope (signed, allowed assets, allowed techniques, window, approver)
- Event (normalized, source, timestamp, raw reference)
- Incident (state, severity, hypothesis, linked events, timeline)
- Action (tool, args, tier, policy decision, approver, result, rollback)
- Finding (Tester results, evidence, remediation)
- AuditEntry (append-only, hash chain)

Raw evidence goes to object storage, not the database.
