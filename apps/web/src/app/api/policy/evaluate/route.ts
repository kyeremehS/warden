import { NextResponse } from "next/server";
import { evaluate } from "@warden/policy-engine";
import { adminSql } from "@/lib/db";
import { appendAuditEntry } from "@warden/audit-log";

type EvaluateBody = {
  customerId: string;
  agent: string;
  tool: string;
  args?: Record<string, unknown>;
  incidentId?: string;
  assetId?: string;
};

type ScopeRow = {
  id: string;
  window_start: Date;
  window_end: Date;
  revoked_at: Date | null;
  allowed_techniques: string[];
};

type AssetRow = {
  id: string;
  criticality: number;
  customer_id: string;
};

export async function POST(request: Request) {
  const body = (await request.json()) as EvaluateBody;
  if (!body?.customerId || !body?.agent || !body?.tool) {
    return NextResponse.json(
      { error: "customerId, agent and tool are required" },
      { status: 400 },
    );
  }

  const sql = adminSql();

  let asset: AssetRow | undefined;
  if (body.assetId) {
    const assetRows = await sql`
      SELECT id, criticality, customer_id FROM assets
      WHERE id = ${body.assetId} AND customer_id = ${body.customerId}
    `;
    const row = (assetRows as unknown as AssetRow[])[0];
    if (!row) {
      const verdict = { decision: "deny", reason: "asset not found for customer" };
      await recordDecision(sql, body, verdict);
      return NextResponse.json({ verdict });
    }
    asset = row;
  }

  const scopeRows = await sql`
    SELECT s.id, s.window_start, s.window_end, s.revoked_at, s.allowed_techniques
    FROM scopes s
    WHERE s.customer_id = ${body.customerId}
      AND s.revoked_at IS NULL
      AND now() BETWEEN s.window_start AND s.window_end
    ORDER BY s.created_at DESC
    LIMIT 1
  `;
  const scope = (scopeRows as unknown as ScopeRow[])[0];

  const scopeDoc = scope
    ? {
        scopeId: scope.id,
        customerId: body.customerId,
        allowedAssets: (
          (await sql`SELECT asset_id FROM scope_assets WHERE scope_id = ${scope.id}`) as unknown as Array<{ asset_id: string }>
        ).map((r) => r.asset_id),
        allowedTechniques: scope.allowed_techniques,
        windowStart: new Date(scope.window_start).toISOString(),
        windowEnd: new Date(scope.window_end).toISOString(),
        approver: "scope",
        issuedAt: new Date(scope.window_start).toISOString(),
      }
    : undefined;

  const verdict = evaluate({
    agent: body.agent,
    tool: body.tool,
    args: body.args ?? {},
    ...(body.incidentId !== undefined ? { incidentId: body.incidentId } : {}),
    ...(scopeDoc !== undefined ? { scope: scopeDoc } : {}),
    scopeRevoked: false,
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

  await recordDecision(sql, body, verdict);
  return NextResponse.json({ verdict });
}

async function recordDecision(
  sql: ReturnType<typeof adminSql>,
  body: EvaluateBody,
  verdict: { decision: string; reason: string },
) {
  await appendAuditEntry(sql, {
    customerId: body.customerId,
    kind: "policy.decision",
    payload: {
      agent: body.agent,
      tool: body.tool,
      decision: verdict.decision,
      reason: verdict.reason,
      incidentId: body.incidentId ?? null,
    },
  });
}
