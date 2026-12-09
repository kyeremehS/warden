import Link from "next/link";
import { revalidatePath } from "next/cache";
import { sql } from "drizzle-orm";
import { adminSql, tenantDb } from "@/lib/db";
import { selectedCustomer } from "@/lib/tenant";
import { signingKeys } from "@/lib/scope-keys";
import { signScope } from "@warden/policy-engine";
import type { ScopeDocument } from "@warden/shared";
import { appendAuditEntry } from "@warden/audit-log";

export const dynamic = "force-dynamic";

type Row = Record<string, unknown>;

async function createScope(formData: FormData) {
  "use server";
  const customerId = String(formData.get("customerId"));
  const approver = String(formData.get("approver") || "approver@example.com");
  const techniques = String(formData.get("techniques") || "")
    .split(",")
    .map((t) => t.trim())
    .filter(Boolean);
  const assetIds = formData.getAll("assetIds").map(String);
  const windowStart = new Date(String(formData.get("windowStart")));
  const windowEnd = new Date(String(formData.get("windowEnd")));
  if (Number.isNaN(windowStart.getTime()) || Number.isNaN(windowEnd.getTime())) {
    throw new Error("invalid scope window");
  }

  const admin = adminSql();
  const [assetRows, scopeRows] = await admin.begin(async (tx) => {
    const assets = await tx`
      SELECT id FROM assets
      WHERE customer_id = ${customerId} AND id = ANY(${assetIds})
    `;
    const inserted = await tx`
      INSERT INTO scopes (customer_id, signature, allowed_techniques, window_start, window_end, approver)
      VALUES (${customerId}, 'pending', ${techniques}, ${windowStart.toISOString()}, ${windowEnd.toISOString()}, ${approver})
      RETURNING id
    `;
    const scopeId = (inserted[0] as { id: string }).id;
    for (const asset of assets as Array<{ id: string }>) {
      await tx`
        INSERT INTO scope_assets (scope_id, asset_id) VALUES (${scopeId}, ${asset.id})
      `;
    }
    return [assets, inserted] as const;
  });

  const scopeId = (scopeRows[0] as { id: string }).id;
  const doc: ScopeDocument = {
    scopeId,
    customerId,
    allowedAssets: (assetRows as Array<{ id: string }>).map((a) => a.id),
    allowedTechniques: techniques,
    windowStart: windowStart.toISOString(),
    windowEnd: windowEnd.toISOString(),
    approver,
    issuedAt: new Date().toISOString(),
  };
  const signature = signScope(doc, signingKeys().privateKeyPem);
  await admin`UPDATE scopes SET signature = ${signature} WHERE id = ${scopeId}`;
  await appendAuditEntry(admin, {
    customerId,
    kind: "scope.created",
    payload: { scopeId, approver, techniques, allowedAssets: doc.allowedAssets },
  });
  revalidatePath("/scopes");
}

async function revokeScope(formData: FormData) {
  "use server";
  const scopeId = String(formData.get("scopeId"));
  const customerId = String(formData.get("customerId"));
  const admin = adminSql();
  await admin`UPDATE scopes SET revoked_at = now() WHERE id = ${scopeId} AND revoked_at IS NULL`;
  await appendAuditEntry(admin, {
    customerId,
    kind: "scope.revoked",
    payload: { scopeId },
  });
  revalidatePath("/scopes");
}

export default async function Scopes() {
  const customer = await selectedCustomer();
  if (!customer) {
    return <p>Select a customer on the <Link href="/">overview</Link> first.</p>;
  }

  const { db, client } = await tenantDb(customer.id);
  try {
    const scopes = (
      await db.execute<Row>(
        sql`SELECT id, signature, allowed_techniques, window_start, window_end,
                   approver, revoked_at, created_at
            FROM scopes ORDER BY created_at DESC`,
      )
    ).rows;
    const assets = (
      await db.execute<Row>(sql`SELECT id, name, type FROM assets ORDER BY name`)
    ).rows;

    return (
      <>
        <h1>Scopes</h1>

        <h2>Create scope</h2>
        <form action={createScope}>
          <input type="hidden" name="customerId" value={customer.id} />
          <p>
            <label>Approver email: <input name="approver" required /></label>
          </p>
          <p>
            <label>
              Techniques (comma-separated MITRE IDs):{" "}
              <input name="techniques" placeholder="T1046, T1110" required />
            </label>
          </p>
          <p>
            <label>Window start: <input type="datetime-local" name="windowStart" required /></label>{" "}
            <label>Window end: <input type="datetime-local" name="windowEnd" required /></label>
          </p>
          <p>Assets in scope:</p>
          {assets.length === 0 && <p>No assets yet.</p>}
          <ul>
            {assets.map((a) => (
              <li key={String(a.id)}>
                <label>
                  <input type="checkbox" name="assetIds" value={String(a.id)} />
                  {String(a.name)} ({String(a.type)})
                </label>
              </li>
            ))}
          </ul>
          <button type="submit">Create and sign scope</button>
        </form>

        <h2>Existing scopes</h2>
        {scopes.length === 0 && <p>No scopes yet.</p>}
        <table cellPadding={6} style={{ borderCollapse: "collapse" }}>
          <thead>
            <tr>
              <th>Created</th>
              <th>Window</th>
              <th>Techniques</th>
              <th>Approver</th>
              <th>Status</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {scopes.map((s) => {
              const revoked = s.revoked_at !== null;
              return (
                <tr key={String(s.id)}>
                  <td>{new Date(String(s.created_at)).toISOString().slice(0, 16)}Z</td>
                  <td>
                    {new Date(String(s.window_start)).toISOString().slice(0, 16)}Z →{" "}
                    {new Date(String(s.window_end)).toISOString().slice(0, 16)}Z
                  </td>
                  <td>{String(s.allowed_techniques)}</td>
                  <td>{String(s.approver)}</td>
                  <td>{revoked ? "revoked" : "active"}</td>
                  <td>
                    {!revoked && (
                      <form action={revokeScope}>
                        <input type="hidden" name="scopeId" value={String(s.id)} />
                        <input type="hidden" name="customerId" value={customer.id} />
                        <button type="submit">Revoke</button>
                      </form>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </>
    );
  } finally {
    await client.end();
  }
}
