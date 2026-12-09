import { test } from "node:test";
import assert from "node:assert/strict";
import postgres from "postgres";
import {
  appendAuditEntry,
  verifyAuditChain,
} from "../src/store.js";

const URL = process.env.DATABASE_URL ?? "postgres://warden:warden@localhost:5433/warden";

test("audit chain appends, verifies, and detects tampering", async () => {
  const sql = postgres(URL, { max: 1 });
  try {
    await sql`DELETE FROM audit_entries`;

    const first = await appendAuditEntry(sql, {
      customerId: null,
      kind: "platform.boot",
      payload: { note: "chain start" },
    });
    const second = await appendAuditEntry(sql, {
      customerId: null,
      kind: "agent.tool_call",
      payload: { tool: "query_logs", decision: "allow" },
    });
    const third = await appendAuditEntry(sql, {
      customerId: null,
      kind: "action.executed",
      payload: { tool: "block_ip", tier: 1 },
    });

    assert.equal(first.previousHash, "0".repeat(64));
    assert.equal(second.previousHash, first.hash);
    assert.equal(third.previousHash, second.hash);

    const good = await verifyAuditChain(sql);
    assert.equal(good.valid, true);
    assert.equal(good.entries, 3);

    await sql`
      UPDATE audit_entries SET payload = '{"tampered": true}'::jsonb
      WHERE seq = ${second.seq}
    `;
    const bad = await verifyAuditChain(sql);
    assert.equal(bad.valid, false);
    if (!bad.valid) {
      assert.equal(bad.brokenAtSeq, second.seq);
      assert.match(bad.reason, /recomputed hash/);
    }
  } finally {
    await sql`DELETE FROM audit_entries`;
    await sql.end();
  }
});

test("concurrent appends do not fork the chain", async () => {
  const sql = postgres(URL, { max: 5 });
  try {
    await sql`DELETE FROM audit_entries`;
    const writes = Array.from({ length: 5 }, (_, i) =>
      appendAuditEntry(sql, {
        customerId: null,
        kind: "concurrent.test",
        payload: { i },
      }),
    );
    await Promise.all(writes);

    const result = await verifyAuditChain(sql);
    assert.equal(result.valid, true);
    assert.equal(result.entries, 5);
  } finally {
    await sql`DELETE FROM audit_entries`;
    await sql.end();
  }
});
