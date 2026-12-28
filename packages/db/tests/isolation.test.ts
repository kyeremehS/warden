import { test } from "node:test";
import assert from "node:assert/strict";
import postgres from "postgres";

const URL = process.env.DATABASE_URL ?? "postgres://warden:warden@localhost:5433/warden";

type TenantFixture = {
  customerId: string;
  assetId: string;
  eventId: string;
  scoped: postgres.Sql;
};

type IdRow = { id: string };

async function seedTenant(admin: postgres.Sql, name: string): Promise<TenantFixture> {
  const [customer] = (await admin`
    INSERT INTO customers (name, region) VALUES (${name}, 'GH') RETURNING id
  `) as unknown as IdRow[];

  const [asset] = (await admin`
    INSERT INTO assets (customer_id, type, name) VALUES (${customer.id}, 'host', 'host-1')
    RETURNING id
  `) as unknown as IdRow[];

  const [event] = (await admin`
    INSERT INTO events (customer_id, source, source_event_id, occurred_at, payload)
    VALUES (${customer.id}, 'cloud-audit', ${crypto.randomUUID()}, now(), '{}')
    RETURNING id
  `) as unknown as IdRow[];

  const scoped = postgres(URL, {
    user: "warden_tenant",
    password: "warden_tenant",
    max: 1,
  });
  await scoped.unsafe(
    `SELECT set_config('warden.customer_id', $1, false)`,
    [customer.id],
  );

  return { customerId: customer.id, assetId: asset.id, eventId: event.id, scoped };
}

test("tenant connection sees only its own rows", async () => {
  const admin = postgres(URL, { max: 1 });
  const clients: postgres.Sql[] = [admin];
  try {
    const a = await seedTenant(admin, "tenant-a");
    const b = await seedTenant(admin, "tenant-b");
    clients.push(a.scoped, b.scoped);

    const aEvents = (await a.scoped`SELECT id FROM events`) as unknown as IdRow[];
    assert.equal(aEvents.length, 1, "tenant A should see exactly its one event");
    assert.equal(aEvents[0].id, a.eventId);

    const aCustomers = (await a.scoped`SELECT id FROM customers`) as unknown as IdRow[];
    assert.equal(aCustomers.length, 1, "tenant A should see only itself");

    const crossRead = (await a.scoped`
      SELECT id FROM events WHERE customer_id = ${b.customerId}
    `) as unknown as IdRow[];
    assert.equal(crossRead.length, 0, "tenant A must not read tenant B events");

    await assert.rejects(
      a.scoped`
      INSERT INTO events (customer_id, source, source_event_id, occurred_at, payload)
      VALUES (${b.customerId}, 'cloud-audit', 'sneaky', now(), '{}')
    `,
      (err: { code?: string }) => err.code === "42501",
      "tenant A must not insert for tenant B (RLS violation)",
    );

    const crossUpdate = await a.scoped`
      UPDATE events SET source = 'hijacked' WHERE id = ${b.eventId}
    `;
    assert.equal(crossUpdate.count, 0, "tenant A must not update tenant B events");

    const [bEvent] = (await admin`
      SELECT source FROM events WHERE id = ${b.eventId}
    `) as unknown as { source: string }[];
    assert.equal(bEvent.source, "cloud-audit", "tenant B row must be untouched");
  } finally {
    for (const client of clients.reverse()) {
      await client.end().catch(() => {});
    }
  }
});

test("customer and join tables have forced row-level security", async () => {
  const admin = postgres(URL, { max: 1 });
  try {
    const rows = (await admin`
      SELECT relname, relrowsecurity, relforcerowsecurity
      FROM pg_class
      WHERE relname IN (
        'customers', 'scope_assets', 'incident_events', 'incident_timeline'
      )
      ORDER BY relname
    `) as unknown as Array<{
      relname: string;
      relrowsecurity: boolean;
      relforcerowsecurity: boolean;
    }>;
    assert.deepEqual(
      rows.map((row) => row.relname),
      ["customers", "incident_events", "incident_timeline", "scope_assets"],
    );
    for (const row of rows) {
      assert.equal(row.relrowsecurity, true, `${row.relname} RLS must be enabled`);
      assert.equal(
        row.relforcerowsecurity,
        true,
        `${row.relname} RLS must be forced`,
      );
    }
  } finally {
    await admin.end();
  }
});

test("join policies reject cross-customer endpoints", async () => {
  const admin = postgres(URL, { max: 1 });
  const clients: postgres.Sql[] = [admin];
  try {
    const a = await seedTenant(admin, "join-a");
    const b = await seedTenant(admin, "join-b");
    clients.push(a.scoped, b.scoped);
    const [scope] = (await admin`
      INSERT INTO scopes (
        customer_id, signature, window_start, window_end, approver
      ) VALUES (
        ${a.customerId}, 'pending', now() - interval '1 hour',
        now() + interval '1 hour', 'test'
      ) RETURNING id
    `) as unknown as IdRow[];
    const [incident] = (await admin`
      INSERT INTO incidents (customer_id) VALUES (${a.customerId}) RETURNING id
    `) as unknown as IdRow[];

    await assert.rejects(
      a.scoped`
        INSERT INTO scope_assets (scope_id, asset_id)
        VALUES (${scope.id}, ${b.assetId})
      `,
      (err: { code?: string }) => err.code === "42501",
    );
    await assert.rejects(
      a.scoped`
        INSERT INTO incident_events (incident_id, event_id)
        VALUES (${incident.id}, ${b.eventId})
      `,
      (err: { code?: string }) => err.code === "42501",
    );

    await a.scoped`
      INSERT INTO scope_assets (scope_id, asset_id)
      VALUES (${scope.id}, ${a.assetId})
    `;
    await a.scoped`
      INSERT INTO incident_events (incident_id, event_id)
      VALUES (${incident.id}, ${a.eventId})
    `;
  } finally {
    for (const client of clients.reverse()) {
      await client.end().catch(() => {});
    }
  }
});

test("audit entries are append-only for the tenant role", async () => {
  const admin = postgres(URL, { max: 1 });
  const clients: postgres.Sql[] = [admin];
  let entrySeq: number | undefined;
  try {
    const a = await seedTenant(admin, "audit-a");
    clients.push(a.scoped);
    const hash = (crypto.randomUUID() + crypto.randomUUID()).replaceAll("-", "");
    const [entry] = (await a.scoped`
      INSERT INTO audit_entries (customer_id, kind, payload, previous_hash, hash)
      VALUES (
        ${a.customerId}, 'test.tenant', '{}'::jsonb, ${"0".repeat(64)}, ${hash}
      )
      RETURNING seq
    `) as unknown as Array<{ seq: number }>;
    entrySeq = Number(entry.seq);

    const visible = (await a.scoped`
      SELECT seq FROM audit_entries WHERE seq = ${entrySeq}
    `) as unknown as Array<{ seq: number }>;
    assert.equal(visible.length, 1, "tenant can read its own audit entries");

    await assert.rejects(
      a.scoped`
        UPDATE audit_entries SET kind = 'tampered' WHERE seq = ${entrySeq}
      `,
      (err: { code?: string }) => err.code === "42501",
      "tenant must not update audit entries",
    );
    await assert.rejects(
      a.scoped`
        DELETE FROM audit_entries WHERE seq = ${entrySeq}
      `,
      (err: { code?: string }) => err.code === "42501",
      "tenant must not delete audit entries",
    );

    const policies = (await admin`
      SELECT cmd FROM pg_policies
      WHERE schemaname = 'public' AND tablename = 'audit_entries'
      ORDER BY policyname
    `) as unknown as Array<{ cmd: string }>;
    assert.deepEqual(
      policies.map((row) => row.cmd).sort(),
      ["INSERT", "SELECT"],
      "audit entries expose only SELECT and INSERT policies",
    );
  } finally {
    if (entrySeq !== undefined) {
      await admin`DELETE FROM audit_entries WHERE seq = ${entrySeq}`;
    }
    for (const client of clients.reverse()) {
      await client.end().catch(() => {});
    }
  }
});
