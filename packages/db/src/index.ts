import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";
import * as schema from "./schema.js";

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

export type Db = ReturnType<typeof connect>;

export * from "./queue.js";

export { schema };
