import { test } from "node:test";
import assert from "node:assert/strict";
import postgres from "postgres";
import {
  normalizeCloudAuditRecord,
  normalizeIdentityProviderRecord,
} from "../src/normalize.js";
import { ingestEvents, runConnector } from "../src/ingest.js";
import {
  cloudAuditLogConnector,
  identityProviderConnector,
} from "../src/connectors.js";

const URL = process.env.DATABASE_URL ?? "postgres://warden:warden@localhost:5433/warden";

async function seedCustomer(sql: postgres.Sql): Promise<string> {
  const rows = await sql`
    INSERT INTO customers (name, region) VALUES ('conn-test', 'GH') RETURNING id
  `;
  return (rows[0] as { id: string }).id;
}

test("cloud audit normalization maps common shapes and drops invalid records", () => {
  const gcpLike = normalizeCloudAuditRecord({
    insertId: "abc-1",
    timestamp: "2026-12-09T10:00:00Z",
    principalEmail: "admin@bank.com",
    eventName: "storage.objects.delete",
    resource: "buckets/pilot-data",
    sourceIPAddress: "203.0.113.9",
    status: "SUCCESS",
  });
  assert.ok(gcpLike);
  assert.equal(gcpLike.payload.actor, "admin@bank.com");
  assert.equal(gcpLike.payload.action, "storage.objects.delete");
  assert.equal(gcpLike.payload.sourceIp, "203.0.113.9");

  assert.equal(normalizeCloudAuditRecord({ timestamp: "2026-12-09T10:00:00Z" }), null);
  assert.equal(
    normalizeCloudAuditRecord({ event_id: "x", timestamp: "not-a-date", action: "y" }),
    null,
  );
});

test("identity provider normalization maps common shapes", () => {
  const oktaLike = normalizeIdentityProviderRecord({
    eventId: "evt-7",
    publishedAt: "2026-12-09T10:05:00Z",
    user: "ceo@bank.com",
    eventType: "user.session.start",
    ipAddress: "198.51.100.4",
    outcome: "SUCCESS",
  });
  assert.ok(oktaLike);
  assert.equal(oktaLike.payload.actor, "ceo@bank.com");
  assert.equal(oktaLike.payload.action, "user.session.start");
});

test("ingest dedups and enqueues triage jobs for inserted events only", async () => {
  const sql = postgres(URL, { max: 2 });
  try {
    const customerIdFresh = await seedCustomer(sql);
    await sql`DELETE FROM jobs WHERE queue = 'triage' AND payload->>'customerId' = ${customerIdFresh}`;
    await sql`DELETE FROM events WHERE customer_id = ${customerIdFresh}`;

    const event = {
      sourceEventId: "evt-dedup-1",
      occurredAt: new Date("2026-12-09T10:00:00Z"),
      payload: {
        actor: "admin@bank.com",
        action: "role.create",
        resource: "roles/admin",
        sourceIp: "203.0.113.1",
        outcome: "SUCCESS",
      },
    };

    const first = await ingestEvents(sql, {
      customerId: customerIdFresh,
      source: "cloud-audit",
      events: [event],
    });
    assert.equal(first.inserted, 1);
    assert.equal(first.enqueued, 1);

    const second = await ingestEvents(sql, {
      customerId: customerIdFresh,
      source: "cloud-audit",
      events: [event],
    });
    assert.equal(second.inserted, 0);
    assert.equal(second.duplicates, 1);
    assert.equal(second.enqueued, 0);

    const jobs = await sql`
      SELECT count(*)::int AS n FROM jobs
      WHERE queue = 'triage' AND payload->>'customerId' = ${customerIdFresh}
    `;
    assert.equal((jobs[0] as { n: number }).n, 1, "one triage job per inserted event");

    await sql`DELETE FROM jobs WHERE queue = 'triage' AND payload->>'customerId' = ${customerIdFresh}`;
    await sql`DELETE FROM events WHERE customer_id = ${customerIdFresh}`;
    await sql`DELETE FROM customers WHERE id = ${customerIdFresh}`;
  } finally {
    await sql.end();
  }
});

test("connectors run end to end with fake fetchers", async () => {
  const sql = postgres(URL, { max: 2 });
  try {
    const customerId = await seedCustomer(sql);
    await sql`DELETE FROM jobs WHERE queue = 'triage' AND payload->>'customerId' = ${customerId}`;
    await sql`DELETE FROM events WHERE customer_id = ${customerId}`;

    const cloud = cloudAuditLogConnector(async () => [
      {
        insertId: "c-1",
        timestamp: "2026-12-09T11:00:00Z",
        principalEmail: "svc@bank.com",
        eventName: "iam.roles.create",
        resource: "roles/auditor",
        sourceIPAddress: "203.0.113.2",
        status: "SUCCESS",
      },
      { garbage: true },
    ]);
    const cloudResult = await cloud.run(sql, customerId);
    assert.equal(cloudResult.fetched, 2);
    assert.equal(cloudResult.inserted, 1);

    const idp = identityProviderConnector(async () => [
      {
        uuid: "i-1",
        publishedAt: "2026-12-09T11:05:00Z",
        user: "cto@bank.com",
        eventType: "user.login.fail",
        ipAddress: "198.51.100.9",
        outcome: "FAILURE",
      },
    ]);
    const idpResult = await idp.run(sql, customerId);
    assert.equal(idpResult.inserted, 1);

    const events = await sql`SELECT source, count(*)::int AS n FROM events WHERE customer_id = ${customerId} GROUP BY source`;
    const bySource = new Map(
      (events as unknown as Array<{ source: string; n: number }>).map((r) => [r.source, r.n]),
    );
    assert.equal(bySource.get("cloud-audit"), 1);
    assert.equal(bySource.get("identity-provider"), 1);

    // Re-running the same connectors must not duplicate anything.
    const repeat = await runConnector(sql, {
      customerId,
      source: "cloud-audit",
      fetcher: async () => [
        {
          insertId: "c-1",
          timestamp: "2026-12-09T11:00:00Z",
          principalEmail: "svc@bank.com",
          eventName: "iam.roles.create",
        },
      ],
      normalize: normalizeCloudAuditRecord,
    });
    assert.equal(repeat.inserted, 0);
    assert.equal(repeat.duplicates, 1);

    await sql`DELETE FROM jobs WHERE queue = 'triage' AND payload->>'customerId' = ${customerId}`;
    await sql`DELETE FROM events WHERE customer_id = ${customerId}`;
    await sql`DELETE FROM customers WHERE id = ${customerId}`;
  } finally {
    await sql.end();
  }
});
