import { createHash } from "node:crypto";

export type AuditEntry = {
  id: string;
  timestamp: string;
  payload: string;
  previousHash: string;
  hash: string;
};

export function hashEntry(entry: Omit<AuditEntry, "hash">): string {
  return createHash("sha256")
    .update(`${entry.previousHash}${entry.timestamp}${entry.payload}`)
    .digest("hex");
}

export function verifyChain(entries: AuditEntry[]): boolean {
  for (let i = 1; i < entries.length; i++) {
    const current = entries[i]!;
    const previous = entries[i - 1]!;
    if (current.previousHash !== previous.hash) return false;
    if (current.hash !== hashEntry(current)) return false;
  }
  return true;
}
