import type postgres from "postgres";
import {
  GENESIS_HASH,
  computeHash,
  type AuditRecord,
  type NewAuditEntry,
} from "./chain.js";

type RawRow = {
  seq: number;
  customer_id: string | null;
  kind: string;
  payload: unknown;
  previous_hash: string;
  hash: string;
  at: Date | string;
};

function toIso(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : value;
}

/**
 * Drivers may return jsonb columns as pre-stringified text. Normalize to the
 * parsed value so hashing is identical on append and verify. Values that are
 * not parseable (or parse to scalars) stay as they are.
 */
function normalizePayload(value: unknown): unknown {
  if (typeof value !== "string") return value;
  try {
    const parsed: unknown = JSON.parse(value);
    if (parsed !== null && typeof parsed === "object") return parsed;
    return value;
  } catch {
    return value;
  }
}

function fromRow(row: RawRow): AuditRecord {
  return {
    seq: Number(row.seq),
    customerId: row.customer_id,
    kind: row.kind,
    payload: normalizePayload(row.payload),
    previousHash: row.previous_hash,
    hash: row.hash,
    at: toIso(row.at),
  };
}

/**
 * Appends an entry to the chain. The last row is locked FOR UPDATE inside a
 * transaction so concurrent appenders cannot fork the chain.
 */
export async function appendAuditEntry(
  sql: postgres.Sql,
  entry: NewAuditEntry,
): Promise<AuditRecord> {
  return sql.begin(async (tx) => {
    await tx`SELECT pg_advisory_xact_lock(7250342170420061)`;
    const last = await tx`
      SELECT hash FROM audit_entries ORDER BY seq DESC LIMIT 1
    `;
    const previousHash =
      (last[0] as RawRow | undefined)?.hash ?? GENESIS_HASH;
    const at = new Date().toISOString();
    const hash = computeHash(previousHash, {
      customerId: entry.customerId,
      kind: entry.kind,
      payload: entry.payload,
      at,
    });
    const inserted = await tx`
      INSERT INTO audit_entries (customer_id, kind, payload, previous_hash, hash, at)
      VALUES (${entry.customerId}, ${entry.kind},
              ${JSON.stringify(entry.payload)}::jsonb, ${previousHash}, ${hash}, ${at})
      RETURNING seq, customer_id, kind, payload, previous_hash, hash, at
    `;
    return fromRow(inserted[0] as RawRow);
  }) as unknown as Promise<AuditRecord>;
}

export type ChainVerification =
  | { valid: true; entries: number }
  | { valid: false; entries: number; brokenAtSeq: number; reason: string };

export async function verifyAuditChain(
  sql: postgres.Sql,
): Promise<ChainVerification> {
  const rows = await sql`
    SELECT seq, customer_id, kind, payload, previous_hash, hash, at
    FROM audit_entries ORDER BY seq ASC
  `;
  const entries = (rows as unknown as RawRow[]).map(fromRow);

  let expectedPrevious = GENESIS_HASH;
  for (const entry of entries) {
    if (entry.previousHash !== expectedPrevious) {
      return {
        valid: false,
        entries: entries.length,
        brokenAtSeq: entry.seq,
        reason: "previous hash does not match parent",
      };
    }
    const recomputed = computeHash(entry.previousHash, {
      customerId: entry.customerId,
      kind: entry.kind,
      payload: entry.payload,
      at: entry.at,
    });
    if (recomputed !== entry.hash) {
      return {
        valid: false,
        entries: entries.length,
        brokenAtSeq: entry.seq,
        reason: "stored hash does not match recomputed hash",
      };
    }
    expectedPrevious = entry.hash;
  }
  return { valid: true, entries: entries.length };
}
