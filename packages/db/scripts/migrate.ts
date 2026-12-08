import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import postgres from "postgres";
import { connect } from "../src/index.js";
import { migrate } from "drizzle-orm/postgres-js/migrator";

const url = process.env.DATABASE_URL ?? "postgres://warden:warden@localhost:5433/warden";

const db = connect(url);
try {
  await migrate(db, { migrationsFolder: "./drizzle" });
  const here = dirname(fileURLToPath(import.meta.url));
  const rls = readFileSync(join(here, "../src/rls.sql"), "utf8");
  const raw = postgres(url);
  await raw.unsafe(rls, { prepare: false });
  await raw.end();
  console.log("migrations applied");
} finally {
  process.exit(0);
}
