import Link from "next/link";
import { sql } from "drizzle-orm";
import { tenantDb } from "@/lib/db";
import { selectedCustomer } from "@/lib/tenant";

export const dynamic = "force-dynamic";

type Row = Record<string, unknown>;

export default async function IncidentDetail({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;
  const customer = await selectedCustomer();
  if (!customer) {
    return <p>Select a customer on the <Link href="/">overview</Link> first.</p>;
  }

  const { db, client } = await tenantDb(customer.id);
  try {
    const incident = (await db.execute<Row>(
      sql`SELECT * FROM incidents WHERE id = ${id}`,
    )).rows[0];
    if (!incident) {
      return <p>Incident not found.</p>;
    }

    const timeline = (
      await db.execute<Row>(
        sql`SELECT kind, body, at FROM incident_timeline
            WHERE incident_id = ${id} ORDER BY at ASC`,
      )
    ).rows;
    const actions = (
      await db.execute<Row>(
        sql`SELECT tool, tier, policy_decision, policy_reason, approver, executed_at
            FROM actions WHERE incident_id = ${id} ORDER BY decided_at ASC`,
      )
    ).rows;

    return (
      <>
        <p><Link href="/incidents">← All incidents</Link></p>
        <h1>Incident {String(incident.id).slice(0, 8)}…</h1>
        <p>
          State: <strong>{String(incident.state)}</strong> · Severity:{" "}
          {String(incident.severity)} · Hypothesis: {String(incident.hypothesis ?? "—")}
        </p>

        <h2>Timeline</h2>
        {timeline.length === 0 && <p>No timeline entries.</p>}
        <ol>
          {timeline.map((t, i) => (
            <li key={i}>
              <strong>{String(t.kind)}</strong> — {new Date(String(t.at)).toISOString()}
              <pre style={{ whiteSpace: "pre-wrap" }}>
                {JSON.stringify(t.body, null, 2)}
              </pre>
            </li>
          ))}
        </ol>

        <h2>Actions and policy decisions</h2>
        {actions.length === 0 && <p>No actions.</p>}
        <table cellPadding={6} style={{ borderCollapse: "collapse" }}>
          <thead>
            <tr>
              <th>Tool</th>
              <th>Tier</th>
              <th>Decision</th>
              <th>Reason</th>
              <th>Approver</th>
              <th>Executed</th>
            </tr>
          </thead>
          <tbody>
            {actions.map((a, i) => (
              <tr key={i}>
                <td>{String(a.tool)}</td>
                <td>{String(a.tier)}</td>
                <td>{String(a.policy_decision)}</td>
                <td>{String(a.policy_reason)}</td>
                <td>{String(a.approver ?? "—")}</td>
                <td>{a.executed_at ? String(a.executed_at) : "—"}</td>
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
