import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ToolGateway,
  buildRollback,
  type AuditSink,
  type GatewayContext,
} from "../src/gateway.js";
import type { ScopeDocument } from "@warden/shared";

const SCOPE: ScopeDocument = {
  scopeId: "11111111-1111-1111-1111-111111111111",
  customerId: "22222222-2222-2222-2222-222222222222",
  allowedAssets: ["33333333-3333-3333-3333-333333333333"],
  allowedTechniques: ["T1046"],
  windowStart: new Date(Date.now() - 60_000).toISOString(),
  windowEnd: new Date(Date.now() + 60_000).toISOString(),
  approver: "approver@example.com",
  issuedAt: new Date().toISOString(),
};

const ASSET = {
  id: "33333333-3333-3333-3333-333333333333",
  criticality: 3,
  customerId: SCOPE.customerId,
};

type AuditEntry = { customerId: string | null; kind: string; payload: unknown };

function makeAuditSink(entries: AuditEntry[]): AuditSink {
  return {
    async record(entry) {
      entries.push(entry);
    },
  };
}

function makeGateway(entries: AuditEntry[], handlers?: Map<string, (a: Record<string, unknown>) => Promise<unknown>>) {
  const map = handlers ?? new Map();
  if (!map.has("block_ip")) {
    map.set("block_ip", async (args) => ({ blocked: args["ip"] }));
  }
  return new ToolGateway(map, makeAuditSink(entries));
}

function context(overrides: Partial<GatewayContext> = {}): GatewayContext {
  return {
    customerId: SCOPE.customerId,
    scopeState: { scope: SCOPE, revoked: false },
    asset: ASSET,
    ...overrides,
  };
}

test("T1 action executes end to end with rollback and audit entries", async () => {
  const entries: AuditEntry[] = [];
  const gateway = makeGateway(entries);

  const decision = await gateway.execute(
    { agent: "responder", tool: "block_ip", args: { ip: "203.0.113.7" }, incidentId: "inc-1" },
    context(),
  );

  assert.equal(decision.executed, true);
  assert.deepEqual(decision.result, { blocked: "203.0.113.7" });
  assert.deepEqual(decision.rollback, { tool: "unblock_ip", args: { ip: "203.0.113.7" } });

  const kinds = entries.map((e) => e.kind);
  assert.deepEqual(kinds, ["policy.decision", "action.executed"]);
  assert.equal(entries[0].payload && (entries[0].payload as Record<string, unknown>).decision, "allow");
  assert.equal(entries[1].payload && (entries[1].payload as Record<string, unknown>).rollback, decision.rollback);
});

test("T2 action is not executed without approval", async () => {
  const entries: AuditEntry[] = [];
  const gateway = makeGateway(entries);

  const decision = await gateway.execute(
    { agent: "responder", tool: "isolate_host", args: { hostId: "h-1" } },
    context(),
  );

  assert.equal(decision.verdict.decision, "approve");
  assert.equal(decision.executed, false);
  assert.deepEqual(entries.map((e) => e.kind), ["policy.decision"]);
});

test("T3 action is denied and not executed", async () => {
  const entries: AuditEntry[] = [];
  const gateway = makeGateway(entries);

  const decision = await gateway.execute(
    { agent: "responder", tool: "delete_data", args: {} },
    context(),
  );

  assert.equal(decision.verdict.decision, "deny");
  assert.equal(decision.executed, false);
});

test("revoked scope blocks execution", async () => {
  const entries: AuditEntry[] = [];
  const gateway = makeGateway(entries);

  const decision = await gateway.execute(
    { agent: "responder", tool: "block_ip", args: { ip: "1.2.3.4" } },
    context({ scopeState: { scope: SCOPE, revoked: true } }),
  );

  assert.equal(decision.verdict.decision, "deny");
  assert.match(decision.verdict.reason, /revoked/);
});

test("cross-tenant asset is denied even if in scope list", async () => {
  const entries: AuditEntry[] = [];
  const gateway = makeGateway(entries);

  const decision = await gateway.execute(
    { agent: "responder", tool: "block_ip", args: { ip: "1.2.3.4" } },
    context({ asset: { ...ASSET, customerId: "55555555-5555-5555-5555-555555555555" } }),
  );

  assert.equal(decision.verdict.decision, "deny");
  assert.match(decision.verdict.reason, /different customer/);
});

test("denials are audited with the reason", async () => {
  const entries: AuditEntry[] = [];
  const gateway = makeGateway(entries);

  await gateway.execute(
    { agent: "responder", tool: "delete_data", args: {} },
    context(),
  );

  assert.equal(entries.length, 1);
  const payload = entries[0].payload as Record<string, unknown>;
  assert.equal(payload.decision, "deny");
  assert.match(String(payload.reason), /denied in v1/);
});

test("executed T1 action on high-criticality asset waits for approval", async () => {
  const entries: AuditEntry[] = [];
  const gateway = makeGateway(entries);

  const decision = await gateway.execute(
    { agent: "responder", tool: "block_ip", args: { ip: "1.2.3.4" } },
    context({ asset: { ...ASSET, criticality: 9 } }),
  );

  assert.equal(decision.verdict.decision, "approve");
  assert.equal(decision.executed, false);
});

test("rollback instructions exist for every reversible tool", () => {
  for (const tool of [
    "block_ip", "revoke_token", "rotate_key", "add_monitoring",
    "isolate_host", "disable_account", "quarantine_email",
  ]) {
    assert.ok(buildRollback(tool, {}), `missing rollback for ${tool}`);
  }
  assert.equal(buildRollback("open_ticket", {}), null);
  assert.equal(buildRollback("unknown_tool", {}), null);
});
