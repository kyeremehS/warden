import { redirect } from "next/navigation";
import { cookies } from "next/headers";
import { listCustomers } from "@/lib/db";
import { tenantDb } from "@/lib/db";
import { selectedCustomer, TENANT_COOKIE } from "@/lib/tenant";

export const dynamic = "force-dynamic";

export default async function Overview() {
  const customer = await selectedCustomer();

  if (!customer) {
    const customers = await listCustomers();
    return (
      <>
        <h1>Warden</h1>
        <p>
          Select a customer to view. Tenant selection is a dev placeholder —
          real auth lands before pilot.
        </p>
        <ul>
          {customers.map((c) => (
            <li key={c.id} style={{ marginBottom: "0.5rem" }}>
              <form
                action={async (formData: FormData) => {
                  "use server";
                  const id = String(formData.get("customerId"));
                  const store = await cookies();
                  store.set(TENANT_COOKIE, id);
                  redirect("/");
                }}
              >
                <button type="submit" name="customerId" value={c.id} style={{ cursor: "pointer" }}>
                  {c.name} ({c.region})
                </button>
              </form>
            </li>
          ))}
        </ul>
        {customers.length === 0 && <p>No customers yet. Seed one via the DB.</p>}
      </>
    );
  }

  const { db, client } = await tenantDb(customer.id);
  try {
    const [incidentRows, activeScopes, denials] = await Promise.all([
      db.execute<{ n: number }>(
        `SELECT count(*)::int AS n FROM incidents WHERE state <> 'closed'`,
      ),
      db.execute<{ n: number }>(
        `SELECT count(*)::int AS n FROM scopes WHERE revoked_at IS NULL`,
      ),
      db.execute<{ n: number }>(
        `SELECT count(*)::int AS n FROM actions WHERE policy_decision = 'deny'`,
      ),
    ]);

    return (
      <>
        <h1>{customer.name}</h1>
        <p>
          Region: {customer.region} | Tenant: <code>{customer.id}</code>
        </p>
        <ul>
          <li>Open incidents: {incidentRows.rows[0]?.n ?? 0}</li>
          <li>Active scopes: {activeScopes.rows[0]?.n ?? 0}</li>
          <li>Policy denials: {denials.rows[0]?.n ?? 0}</li>
        </ul>
        <p>
          <a href="/incidents">Incidents</a> · <a href="/scopes">Scopes</a>
        </p>
      </>
    );
  } finally {
    await client.end();
  }
}
