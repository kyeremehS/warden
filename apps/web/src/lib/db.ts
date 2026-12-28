import { connectTenant, connect } from "@warden/db";
import postgres from "postgres";

const URL =
  process.env.DATABASE_URL ?? "postgres://warden:warden@localhost:5433/warden";

let cachedAdmin: postgres.Sql | undefined;

export function adminSql(): postgres.Sql {
  if (!cachedAdmin) {
    cachedAdmin = postgres(URL, { max: 3 });
  }
  return cachedAdmin;
}

export async function tenantDb(customerId: string) {
  return connectTenant(URL, customerId);
}

export async function adminDb() {
  const sql = adminSql();
  const client = postgres(URL, { max: 1 });
  return { sql, client };
}

export async function listCustomers(): Promise<
  Array<{ id: string; name: string; region: string }>
> {
  const sql = adminSql();
  return sql<{ id: string; name: string; region: string }[]>`
    SELECT id, name, region FROM customers ORDER BY name
  `;
}

export { URL as DATABASE_URL };
