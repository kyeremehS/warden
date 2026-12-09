import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";
import * as schema from "./schema";

export type Customer = typeof schema.customers.$inferSelect;
export type Asset = typeof schema.assets.$inferSelect;
export type Scope = typeof schema.scopes.$inferSelect;
export type Event = typeof schema.events.$inferSelect;
export type Incident = typeof schema.incidents.$inferSelect;
export type Action = typeof schema.actions.$inferSelect;
export type Finding = typeof schema.findings.$inferSelect;
export type AuditEntry = typeof schema.auditEntries.$inferSelect;
export type IncidentTimelineEntry = typeof schema.incidentTimeline.$inferSelect;

export function connect(databaseUrl: string) {
  const client = postgres(databaseUrl, { max: 10 });
  return drizzle(client, { schema });
}

/**
 * Tenant-scoped connection: uses the restricted warden_tenant role and sets
 * warden.customer_id so row-level security enforces tenant isolation. The
 * returned client must be ended by the caller.
 */
export async function connectTenant(databaseUrl: string, customerId: string) {
  const client = postgres(databaseUrl, {
    max: 1,
    user: "warden_tenant",
    password: process.env.WARDEN_TENANT_PASSWORD ?? "warden_tenant",
  });
  await client.unsafe(
    `SELECT set_config('warden.customer_id', $1, false)`,
    [customerId],
  );
  return {
    db: drizzle(client, { schema }),
    client,
  };
}

export type Db = ReturnType<typeof connect>;

export * from "./queue.js";

export { schema };
