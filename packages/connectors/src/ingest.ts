import postgres from "postgres";
import { enqueueJob, type SqlClient } from "@warden/db";
import type { Fetcher, NormalizedEvent } from "./normalize.js";

export type IngestResult = {
  inserted: number;
  duplicates: number;
  enqueued: number;
};

/**
 * Inserts normalized events for a customer with dedup on
 * (customer_id, source, source_event_id) and enqueues a triage job for
 * every event that was actually inserted. Duplicates are skipped silently.
 */
export async function ingestEvents(
  sql: postgres.Sql,
  input: {
    customerId: string;
    source: string;
    events: NormalizedEvent[];
    triageQueue?: string;
  },
): Promise<IngestResult> {
  return sql.begin(async (tx) => {
    let inserted = 0;
    let duplicates = 0;
    const insertedIds: string[] = [];

    for (const event of input.events) {
      const rows = await tx`
        INSERT INTO events (customer_id, source, source_event_id, occurred_at, payload)
        VALUES (${input.customerId}, ${input.source}, ${event.sourceEventId},
                ${event.occurredAt.toISOString()}, ${JSON.stringify(event.payload)}::jsonb)
        ON CONFLICT (customer_id, source, source_event_id) DO NOTHING
        RETURNING id
      `;
      const row = (rows as unknown as Array<{ id: string }>)[0];
      if (row) {
        inserted++;
        insertedIds.push(row.id);
      } else {
        duplicates++;
      }
    }

    for (const eventId of insertedIds) {
      await enqueueJob(tx as unknown as SqlClient, {
        queue: input.triageQueue ?? "triage",
        type: "triage_event",
        payload: { eventId, customerId: input.customerId, source: input.source },
      });
    }

    return { inserted, duplicates, enqueued: insertedIds.length };
  }) as unknown as Promise<IngestResult>;
}

export type ConnectorResult = IngestResult & { fetched: number };

export async function runConnector(
  sql: postgres.Sql,
  input: {
    customerId: string;
    source: string;
    fetcher: Fetcher;
    normalize: (raw: Record<string, unknown>) => NormalizedEvent | null;
  },
): Promise<ConnectorResult> {
  const rawRecords = await input.fetcher();
  const normalized = rawRecords
    .map((r) => input.normalize(r as Record<string, unknown>))
    .filter((e): e is NormalizedEvent => e !== null);
  const result = await ingestEvents(sql, {
    customerId: input.customerId,
    source: input.source,
    events: normalized,
  });
  return { ...result, fetched: rawRecords.length };
}
