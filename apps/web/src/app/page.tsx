import { redirect } from "next/navigation";
import { cookies } from "next/headers";
import { listCustomers, tenantDb } from "@/lib/db";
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

  const { client } = await tenantDb(customer.id);
  try {
    const counts = await client<{
      open_incidents: number;
      active_scopes: number;
      policy_denials: number;
    }[]>`
      SELECT
        (SELECT count(*)::int FROM incidents WHERE state <> 'closed') AS open_incidents,
        (SELECT count(*)::int FROM scopes WHERE revoked_at IS NULL) AS active_scopes,
        (SELECT count(*)::int FROM actions WHERE policy_decision = 'deny') AS policy_denials
    `;
    const c = counts[0];

    return (
      <>
        <h1>{customer.name}</h1>
        <p>
          Region: {customer.region} | Tenant: <code>{customer.id}</code>
        </p>
        <ul>
          <li>Open incidents: {c?.open_incidents ?? 0}</li>
          <li>Active scopes: {c?.active_scopes ?? 0}</li>
          <li>Policy denials: {c?.policy_denials ?? 0}</li>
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
