import { after, test } from "node:test";
import assert from "node:assert/strict";
import postgres from "postgres";
import {
  generateSigningKeyPair,
  signScope,
} from "@warden/policy-engine";
import type { ScopeDocument } from "@warden/shared";
import { POST } from "../src/app/api/policy/evaluate/route";
import { adminSql } from "../src/lib/db";

const URL =
  process.env.DATABASE_URL ?? "postgres://warden:warden@localhost:5433/warden";
const API_TOKEN = "web-policy-route-test-token";
const keys = generateSigningKeyPair();

process.env.POLICY_API_TOKEN = API_TOKEN;
process.env.SCOPE_SIGNING_KEY = keys.privateKeyPem;
process.env.SCOPE_VERIFY_KEY = keys.publicKeyPem;

const sql = postgres(URL, { max: 1 });

after(async () => {
  await adminSql().end({ timeout: 5 });
  await sql.end({ timeout: 5 });
});

type IdRow = { id: string };
type Verdict = { decision: string; reason: string; tier: number };
type PolicyResponse = { verdict?: Verdict; error?: string };

async function seedCustomer(): Promise<{ customerId: string; assetId: string }> {
  const customerRows = (await sql`
    INSERT INTO customers (name, region)
    VALUES (${`policy-route-${crypto.randomUUID()}`}, 'GH')
    RETURNING id
  `) as unknown as IdRow[];
  const customer = customerRows[0];
  assert.ok(customer);
  const assetRows = (await sql`
    INSERT INTO assets (customer_id, type, name)
    VALUES (${customer.id}, 'host', 'host-1')
    RETURNING id
  `) as unknown as IdRow[];
  const asset = assetRows[0];
  assert.ok(asset);
  return { customerId: customer.id, assetId: asset.id };
}

function makeScope(
  customerId: string,
  assetId: string,
): ScopeDocument {
  return {
    scopeId: crypto.randomUUID(),
    customerId,
    allowedAssets: [assetId],
    allowedTechniques: ["T1046"],
    windowStart: new Date(Date.now() - 60_000).toISOString(),
    windowEnd: new Date(Date.now() + 300_000).toISOString(),
    approver: "approver@example.com",
    issuedAt: new Date().toISOString(),
  };
}

async function insertScope(
  customerId: string,
  assetId: string,
  tamper: boolean,
): Promise<ScopeDocument> {
  const scope = makeScope(customerId, assetId);
  const signature = signScope(scope, keys.privateKeyPem);
  const storedDocument = tamper
    ? { ...scope, allowedAssets: [crypto.randomUUID()] }
    : scope;
  await sql`
    INSERT INTO scopes (
      id, customer_id, signature, document, window_start, window_end, approver
    )
    VALUES (
      ${scope.scopeId}, ${customerId}, ${signature},
      ${JSON.stringify(storedDocument)}::jsonb,
      ${scope.windowStart}::timestamptz,
      ${scope.windowEnd}::timestamptz,
      ${scope.approver}
    )
  `;
  return scope;
}

function evaluateRequest(
  body: unknown,
  token: string | null = API_TOKEN,
): Request {
  const headers: Record<string, string> = {
    "content-type": "application/json",
  };
  if (token !== null) headers.authorization = `Bearer ${token}`;
  return new Request("http://localhost/api/policy/evaluate", {
    method: "POST",
    headers,
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

async function latestDecisionAudit(
  customerId: string,
): Promise<Record<string, unknown>> {
  const rows = (await sql`
    SELECT payload FROM audit_entries
    WHERE customer_id = ${customerId} AND kind = 'policy.decision'
    ORDER BY seq DESC
    LIMIT 1
  `) as unknown as Array<{ payload: unknown }>;
  assert.equal(rows.length, 1);
  const row = rows[0];
  assert.ok(row);
  return (
    typeof row.payload === "string" ? JSON.parse(row.payload) : row.payload
  ) as Record<string, unknown>;
}

test("policy API requires a valid bearer token", async () => {
  const missing = await POST(evaluateRequest({}, null));
  assert.equal(missing.status, 401);
  assert.deepEqual(await missing.json(), { error: "unauthorized" });

  const wrong = await POST(
    evaluateRequest({}, "x".repeat(API_TOKEN.length)),
  );
  assert.equal(wrong.status, 401);
  assert.deepEqual(await wrong.json(), { error: "unauthorized" });
});

test("policy API rejects invalid JSON and malformed bodies", async () => {
  const badJson = await POST(evaluateRequest("{"));
  assert.equal(badJson.status, 400);
  assert.deepEqual(await badJson.json(), { error: "invalid JSON" });

  const malformed = await POST(
    evaluateRequest({ customerId: "c1", agent: "detector", tool: "" }),
  );
  assert.equal(malformed.status, 400);
  const body = (await malformed.json()) as PolicyResponse;
  assert.match(body.error ?? "", /required/);
});

test("tampered signed scope fails closed and is audited", async () => {
  const { customerId, assetId } = await seedCustomer();
  await insertScope(customerId, assetId, true);

  const response = await POST(
    evaluateRequest({
      customerId,
      agent: "responder",
      tool: "block_ip",
      assetId,
      args: { ip: "203.0.113.7" },
    }),
  );
  assert.equal(response.status, 200);
  const { verdict } = (await response.json()) as PolicyResponse;
  assert.equal(verdict?.decision, "deny");
  assert.match(verdict?.reason ?? "", /invalid signed scope/);
  assert.equal(verdict?.tier, 1);

  const audit = await latestDecisionAudit(customerId);
  assert.equal(audit.decision, "deny");
  assert.equal(audit.tool, "block_ip");
  assert.match(String(audit.reason), /invalid signed scope/);
});

test("valid signed scope allows the action and appends an audit entry", async () => {
  const { customerId, assetId } = await seedCustomer();
  await insertScope(customerId, assetId, false);

  const response = await POST(
    evaluateRequest({
      customerId,
      agent: "responder",
      tool: "block_ip",
      assetId,
      incidentId: "incident-1",
      args: { ip: "203.0.113.7" },
    }),
  );
  assert.equal(response.status, 200);
  const { verdict } = (await response.json()) as PolicyResponse;
  assert.equal(verdict?.decision, "allow");
  assert.equal(verdict?.tier, 1);

  const audit = await latestDecisionAudit(customerId);
  assert.equal(audit.agent, "responder");
  assert.equal(audit.tool, "block_ip");
  assert.equal(audit.decision, "allow");
  assert.equal(audit.tier, 1);
  assert.equal(audit.incidentId, "incident-1");
});
