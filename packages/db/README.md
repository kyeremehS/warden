# DB

Postgres schema and migrations for the core entities:

- Customer (tenant, region, compliance profile)
- Asset (type, owner, criticality, in-scope flag)
- Scope (signed, allowed assets, allowed techniques, window, approver)
- Event (normalized, source, timestamp, raw reference, dedup key)
- Incident (state, severity, hypothesis, linked events, timeline)
- Action (tool, args, tier, policy decision, approver, result, rollback)
- Finding (Tester results, evidence, remediation)
- AuditEntry (append-only, hash chain)

Raw evidence goes to object storage, not the database.

## Tenant isolation

Row-level security is enforced at the storage layer, not just in app queries
(`src/rls.sql`):

- Every tenant-scoped table has a `tenant_isolation` policy comparing the
  tenant column against the `warden.customer_id` session setting
- `FORCE ROW LEVEL SECURITY` applies the policy to the table owner as well
- Unset `warden.customer_id` resolves to NULL and yields zero rows: deny by
  default
- Runtime connections must use the non-superuser `warden_tenant` role and set
  the setting per session:
  `SELECT set_config('warden.customer_id', '<uuid>', false)`
- Platform/admin connections (superuser `warden`) bypass RLS by design
- `tests/isolation.test.ts` proves a tenant cannot read, insert, or update
  another tenant's rows

## Commands

```sh
pnpm --filter @warden/db migrate   # drizzle migrations + RLS policies
pnpm --filter @warden/db test      # isolation tests (needs local Postgres)
```

Local Postgres runs on port 5433 (`infra/docker-compose.yml`); set
`DATABASE_URL` to override `postgres://warden:warden@localhost:5433/warden`.
