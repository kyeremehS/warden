import Link from "next/link";
import { tenantDb } from "@/lib/db";
import { selectedCustomer } from "@/lib/tenant";

export const dynamic = "force-dynamic";

type IncidentRow = {
  id: string;
  state: string;
  severity: number;
  hypothesis: string | null;
};

type TimelineRow = { kind: string; body: unknown; at: Date };

type ActionRow = {
  tool: string;
  tier: number;
  policy_decision: string;
  policy_reason: string;
  approver: string | null;
  executed_at: Date | null;
};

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

  const { client } = await tenantDb(customer.id);
  try {
    const incidentRows = await client<IncidentRow[]>`
      SELECT id, state, severity, hypothesis FROM incidents WHERE id = ${id}
    `;
    const incident = incidentRows[0];
    if (!incident) {
      return <p>Incident not found.</p>;
    }

    const timeline = await client<TimelineRow[]>`
      SELECT kind, body, at FROM incident_timeline
      WHERE incident_id = ${id} ORDER BY at ASC
    `;
    const actions = await client<ActionRow[]>`
      SELECT tool, tier, policy_decision, policy_reason, approver, executed_at
      FROM actions WHERE incident_id = ${id} ORDER BY decided_at ASC
    `;

    return (
      <>
        <p><Link href="/incidents">← All incidents</Link></p>
        <h1>Incident {incident.id.slice(0, 8)}…</h1>
        <p>
          State: <strong>{incident.state}</strong> · Severity: {incident.severity} ·
          Hypothesis: {incident.hypothesis ?? "—"}
        </p>

        <h2>Timeline</h2>
        {timeline.length === 0 && <p>No timeline entries.</p>}
        <ol>
          {timeline.map((t, i) => (
            <li key={i}>
              <strong>{t.kind}</strong> — {new Date(t.at).toISOString()}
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
                <td>{a.tool}</td>
                <td>{a.tier}</td>
                <td>{a.policy_decision}</td>
                <td>{a.policy_reason}</td>
                <td>{a.approver ?? "—"}</td>
                <td>{a.executed_at ? new Date(a.executed_at).toISOString() : "—"}</td>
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
