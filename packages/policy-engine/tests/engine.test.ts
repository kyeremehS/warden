import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, type PolicyInput } from "../src/evaluate.js";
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

function base(overrides: Partial<PolicyInput> = {}): PolicyInput {
  return {
    agent: "responder",
    customerId: SCOPE.customerId,
    tool: "block_ip",
    args: { ip: "203.0.113.7" },
    scope: SCOPE,
    asset: ASSET,
    ...overrides,
  };
}

test("unknown tool is denied", () => {
  const v = evaluate(base({ tool: "delete_everything" }));
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /unknown tool/);
});

test("T3 destructive actions are always denied", () => {
  for (const tool of ["delete_data", "wipe_device"]) {
    const v = evaluate(base({ tool }));
    assert.equal(v.decision, "deny");
    assert.match(v.reason, /denied in v1/);
  }
});

test("missing scope is denied", () => {
  const v = evaluate(base({ scope: undefined }));
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /no signed scope/);
});

test("revoked scope is denied", () => {
  const v = evaluate(base({ scopeRevoked: true }));
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /revoked/);
});

test("outside the window is denied", () => {
  const expired: ScopeDocument = {
    ...SCOPE,
    windowStart: "2020-01-01T00:00:00Z",
    windowEnd: "2020-01-02T00:00:00Z",
  };
  const v = evaluate(base({ scope: expired }));
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /outside scope time window/);
});

test("out-of-scope asset is denied", () => {
  const v = evaluate(base({ asset: { ...ASSET, id: "44444444-4444-4444-4444-444444444444" } }));
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /out of scope/);
});

test("asset from another customer is denied", () => {
  const v = evaluate(base({ asset: { ...ASSET, customerId: "55555555-5555-5555-5555-555555555555" } }));
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /different customer/);
});

test("technique not allowed by scope is denied", () => {
  const v = evaluate(
    base({
      agent: "tester",
      tool: "detection_rule_replay",
      args: { technique: "T1486" },
    }),
  );
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /not allowed by scope/);
});

test("non-string technique argument is denied", () => {
  const v = evaluate(
    base({
      agent: "tester",
      tool: "detection_rule_replay",
      args: { technique: 1486 },
    }),
  );
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /not allowed by scope/);
});

test("allowed technique passes tier rules", () => {
  const v = evaluate(
    base({
      agent: "tester",
      tool: "detection_rule_replay",
      args: { technique: "T1046" },
    }),
  );
  assert.equal(v.decision, "allow");
});

test("exhausted agent rate limit is denied", () => {
  const v = evaluate(
    base({
      rateLimits: { agent: { used: 5, limit: 5 }, customer: { used: 0, limit: 100 } },
    }),
  );
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /agent rate limit/);
});

test("exhausted incident rate limit is denied", () => {
  const v = evaluate(
    base({
      incidentId: "i-1",
      rateLimits: {
        agent: { used: 0, limit: 5 },
        customer: { used: 0, limit: 100 },
        incident: { used: 10, limit: 10 },
      },
    }),
  );
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /incident rate limit/);
});

test("T2 without pre-authorization requires approval", () => {
  const v = evaluate(base({ tool: "isolate_host" }));
  assert.equal(v.decision, "approve");
  assert.match(v.reason, /human approval/);
});

test("T2 with pre-authorization on a normal asset is allowed", () => {
  const v = evaluate(base({ tool: "isolate_host", assetPreAuthorized: true }));
  assert.equal(v.decision, "allow");
  assert.match(v.reason, /pre-authorized/);
});

test("T2 pre-authorization does not apply to maximum-criticality assets", () => {
  const v = evaluate(
    base({ tool: "isolate_host", assetPreAuthorized: true, asset: { ...ASSET, criticality: 10 } }),
  );
  assert.equal(v.decision, "approve");
});

test("T1 on high-criticality asset requires approval", () => {
  const v = evaluate(base({ asset: { ...ASSET, criticality: 9 } }));
  assert.equal(v.decision, "approve");
  assert.match(v.reason, /high-criticality/);
});

test("T0 read-only is auto-allowed without an asset", () => {
  const v = evaluate(base({ tool: "query_logs", asset: undefined }));
  assert.equal(v.decision, "allow");
});

test("verdicts are deterministic across repeated evaluation", () => {
  const input = base({ tool: "isolate_host" });
  const a = evaluate(input);
  const b = evaluate(input);
  assert.deepEqual(a, b);
});

test("detector cannot use responder tools even with a valid scope", () => {
  const v = evaluate(base({ agent: "detector", tool: "block_ip" }));
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /not permitted/);
});

test("unknown agents are denied", () => {
  const v = evaluate(base({ agent: "unknown" }));
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /unknown agent/);
});

test("scope-less T0 calls require customer context", () => {
  const v = evaluate(
    base({
      agent: "detector",
      customerId: undefined,
      tool: "query_logs",
      scope: undefined,
      asset: undefined,
    }),
  );
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /customer context/);
});

test("scope-less T0 calls allow an asset in the request customer", () => {
  const v = evaluate(
    base({ agent: "detector", tool: "lookup_asset", scope: undefined }),
  );
  assert.equal(v.decision, "allow");
});

test("scope-less T0 calls reject a cross-customer asset", () => {
  const v = evaluate(
    base({
      agent: "detector",
      tool: "lookup_asset",
      scope: undefined,
      asset: { ...ASSET, customerId: "55555555-5555-5555-5555-555555555555" },
    }),
  );
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /different customer/);
});

test("scope customer must match the request customer", () => {
  const v = evaluate(
    base({ customerId: "55555555-5555-5555-5555-555555555555" }),
  );
  assert.equal(v.decision, "deny");
  assert.match(v.reason, /scope belongs to a different customer/);
});

test("detector allowlist matches the required read-only tools", () => {
  for (const tool of [
    "query_logs",
    "lookup_asset",
    "check_reputation",
    "fetch_related_events",
  ]) {
    const v = evaluate(
      base({
        agent: "detector",
        tool,
        scope: undefined,
        asset: undefined,
      }),
    );
    assert.equal(v.decision, "allow", tool);
  }
  const v = evaluate(
    base({
      agent: "detector",
      tool: "lookup_user",
      scope: undefined,
      asset: undefined,
    }),
  );
  assert.equal(v.decision, "deny");
});
