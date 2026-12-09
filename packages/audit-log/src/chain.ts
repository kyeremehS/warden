import { createHash } from "node:crypto";
import { canonicalJson, type Json } from "./hash.js";

export type AuditRecord = {
  seq: number;
  customerId: string | null;
  kind: string;
  payload: unknown;
  previousHash: string;
  hash: string;
  at: string;
};

export type NewAuditEntry = {
  customerId: string | null;
  kind: string;
  payload: unknown;
};

export function computeHash(
  previousHash: string,
  entry: {
    customerId: string | null;
    kind: string;
    payload: unknown;
    at: string;
  },
): string {
  const canonical = canonicalJson({
    previousHash,
    customerId: entry.customerId,
    kind: entry.kind,
    payload: entry.payload as Json,
    at: entry.at,
  });
  return createHash("sha256").update(canonical).digest("hex");
}

export const GENESIS_HASH = "0".repeat(64);
