import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import postgres from "postgres";
import { drizzle } from "drizzle-orm/postgres-js";
import { migrate } from "drizzle-orm/postgres-js/migrator";
import * as schema from "../src/schema.js";

const url = process.env.DATABASE_URL ?? "postgres://warden:warden@localhost:5433/warden";
const client = postgres(url, { max: 1 });
const db = drizzle(client, { schema });

try {
  await migrate(db, { migrationsFolder: "./drizzle" });
  const here = dirname(fileURLToPath(import.meta.url));
  const rls = readFileSync(join(here, "../src/rls.sql"), "utf8");
  await client.unsafe(rls, { prepare: false });
  console.log("migrations applied");
} finally {
  await client.end();
}
