import Link from "next/link";
import { tenantDb } from "@/lib/db";
import { selectedCustomer } from "@/lib/tenant";

export const dynamic = "force-dynamic";

type IncidentRow = {
  id: string;
  state: string;
  severity: number;
  hypothesis: string | null;
  created_at: Date;
};

export default async function Incidents() {
  const customer = await selectedCustomer();
  if (!customer) {
    return <p>Select a customer on the <Link href="/">overview</Link> first.</p>;
  }

  const { client } = await tenantDb(customer.id);
  try {
    const rows = await client<IncidentRow[]>`
      SELECT id, state, severity, hypothesis, created_at
      FROM incidents ORDER BY created_at DESC LIMIT 100
    `;

    return (
      <>
        <h1>Incidents</h1>
        {rows.length === 0 && <p>No incidents.</p>}
        <table cellPadding={6} style={{ borderCollapse: "collapse" }}>
          <thead>
            <tr>
              <th>Created</th>
              <th>State</th>
              <th>Severity</th>
              <th>Hypothesis</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>{new Date(r.created_at).toISOString().slice(0, 16)}Z</td>
                <td><Link href={`/incidents/${r.id}`}>{r.state}</Link></td>
                <td>{r.severity}</td>
                <td>{r.hypothesis ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </>
    );
  } finally {
    await client.end();
  }
}
