import { timingSafeEqual } from "node:crypto";
import { NextResponse } from "next/server";
import {
  evaluate,
  selectActiveScope,
  TOOL_TIERS,
  type PolicyVerdict,
  type StoredScope,
} from "@warden/policy-engine";
import type { ScopeDocument } from "@warden/shared";
import { appendAuditEntry } from "@warden/audit-log";
import { adminSql } from "@/lib/db";
import { verifyKeys } from "@/lib/scope-keys";

type EvaluateBody = {
  customerId: string;
  agent: string;
  tool: string;
  args?: Record<string, unknown>;
  incidentId?: string;
  assetId?: string;
};

type RawScopeRow = {
  id: string;
  signature: string;
  document: unknown;
};

function parseScopeDocument(value: unknown): ScopeDocument | null {
  let candidate = value;
  if (typeof candidate === "string") {
    try {
      candidate = JSON.parse(candidate) as unknown;
    } catch {
      return null;
    }
  }
  if (
    candidate === null ||
    typeof candidate !== "object" ||
    Array.isArray(candidate)
  ) {
    return null;
  }
  return candidate as ScopeDocument;
}

type AssetRow = {
  id: string;
  criticality: number;
  customer_id: string;
};

function isAuthorized(request: Request): boolean {
  const expected = process.env.POLICY_API_TOKEN;
  const header = request.headers.get("authorization");
  if (!expected || !header?.startsWith("Bearer ")) return false;
  const providedBytes = Buffer.from(header.slice("Bearer ".length));
  const expectedBytes = Buffer.from(expected);
  return (
    providedBytes.length === expectedBytes.length &&
    timingSafeEqual(providedBytes, expectedBytes)
  );
}

function denied(tool: string, reason: string): PolicyVerdict {
  return {
    decision: "deny",
    reason,
    tier: TOOL_TIERS[tool as keyof typeof TOOL_TIERS] ?? -1,
  };
}

export async function POST(request: Request) {
  if (!isAuthorized(request)) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  }

  let body: Partial<EvaluateBody> | null;
  try {
    body = (await request.json()) as Partial<EvaluateBody> | null;
  } catch {
    return NextResponse.json({ error: "invalid JSON" }, { status: 400 });
  }

  if (
    !body ||
    typeof body.customerId !== "string" ||
    typeof body.agent !== "string" ||
    typeof body.tool !== "string" ||
    !body.customerId ||
    !body.agent ||
    !body.tool ||
    (body.incidentId !== undefined && typeof body.incidentId !== "string") ||
    (body.assetId !== undefined && typeof body.assetId !== "string") ||
    (body.args !== undefined &&
      (typeof body.args !== "object" ||
        body.args === null ||
        Array.isArray(body.args)))
  ) {
    return NextResponse.json(
      { error: "customerId, agent, tool and optional string IDs are required" },
      { status: 400 },
    );
  }

  const input = body as EvaluateBody;
  const sql = adminSql();

  let asset: AssetRow | undefined;
  if (input.assetId) {
    const assetRows = await sql`
      SELECT id, criticality, customer_id FROM assets
      WHERE id = ${input.assetId} AND customer_id = ${input.customerId}
    `;
    const row = (assetRows as unknown as AssetRow[])[0];
    if (!row) {
      const verdict = denied(input.tool, "asset not found for customer");
      await recordDecision(sql, input, verdict);
      return NextResponse.json({ verdict });
    }
    asset = row;
  }

  const scopeRows = await sql`
    SELECT id, signature, document
    FROM scopes
    WHERE customer_id = ${input.customerId}
      AND revoked_at IS NULL
      AND now() BETWEEN window_start AND window_end
    ORDER BY created_at DESC
  `;
  const scopes: StoredScope[] = (
    scopeRows as unknown as RawScopeRow[]
  ).map((row) => ({
    id: row.id,
    signature: row.signature,
    document: parseScopeDocument(row.document),
  }));

  const selection = scopes.some((scope) => scope.document)
    ? selectActiveScope(scopes, input.customerId, verifyKeys())
    : {};
  if (selection.error) {
    const verdict = denied(input.tool, selection.error);
    await recordDecision(sql, input, verdict);
    return NextResponse.json({ verdict });
  }
  const scopeDoc: ScopeDocument | undefined = selection.scope;

  const verdict = evaluate({
    agent: input.agent,
    customerId: input.customerId,
    tool: input.tool,
    args: input.args ?? {},
    ...(input.incidentId !== undefined
      ? { incidentId: input.incidentId }
      : {}),
    ...(scopeDoc !== undefined ? { scope: scopeDoc } : {}),
    ...(asset
      ? {
          asset: {
            id: asset.id,
            criticality: asset.criticality,
            customerId: asset.customer_id,
          },
        }
      : {}),
  });

  await recordDecision(sql, input, verdict);
  return NextResponse.json({ verdict });
}

async function recordDecision(
  sql: ReturnType<typeof adminSql>,
  body: EvaluateBody,
  verdict: PolicyVerdict,
) {
  await appendAuditEntry(sql, {
    customerId: body.customerId,
    kind: "policy.decision",
    payload: {
      agent: body.agent,
      tool: body.tool,
      decision: verdict.decision,
      reason: verdict.reason,
      tier: verdict.tier,
      incidentId: body.incidentId ?? null,
    },
  });
}
