import { cookies } from "next/headers";
import { adminSql } from "./db";

export const TENANT_COOKIE = "warden_customer";

export async function selectedCustomerId(): Promise<string | null> {
  const store = await cookies();
  return store.get(TENANT_COOKIE)?.value ?? null;
}

export async function selectedCustomer(): Promise<{
  id: string;
  name: string;
  region: string;
} | null> {
  const id = await selectedCustomerId();
  if (!id) return null;
  const rows = await adminSql()`
    SELECT id, name, region FROM customers WHERE id = ${id}
  `;
  const row = rows[0] as
    | { id: string; name: string; region: string }
    | undefined;
  return row ?? null;
}
