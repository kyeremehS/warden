import postgres from "postgres";
import { jobs } from "./schema.js";

export type JobRow = typeof jobs.$inferSelect;

/**
 * Accepts both a client and a transaction client so queue helpers can run
 * inside caller transactions.
 */
export type SqlClient = postgres.ISql<Record<string, unknown>>;

type RawJobRow = {
  id: string;
  queue: string;
  type: string;
  payload: unknown;
  status: string;
  attempts: number;
  max_attempts: number;
  run_at: Date;
  claimed_by: string | null;
  claimed_at: Date | null;
  completed_at: Date | null;
  last_error: string | null;
  created_at: Date;
};

function fromRaw(row: RawJobRow): JobRow {
  return {
    id: row.id,
    queue: row.queue,
    type: row.type,
    payload: row.payload,
    status: row.status as JobRow["status"],
    attempts: row.attempts,
    maxAttempts: row.max_attempts,
    runAt: row.run_at,
    claimedBy: row.claimed_by,
    claimedAt: row.claimed_at,
    completedAt: row.completed_at,
    lastError: row.last_error,
    createdAt: row.created_at,
  };
}

type Json = string | number | boolean | null | Json[] | { [key: string]: Json };

export type EnqueueInput = {
  queue: string;
  type: string;
  /** Must be JSON-serializable (stored as jsonb). */
  payload: Json;
  runAt?: Date;
  maxAttempts?: number;
};

export async function enqueueJob(
  sql: SqlClient,
  input: EnqueueInput,
): Promise<JobRow> {
  const rows = await sql`
    INSERT INTO jobs (queue, type, payload, run_at, max_attempts)
    VALUES (${input.queue}, ${input.type},
            ${sql.json(input.payload)},
            ${input.runAt ?? new Date()},
            ${input.maxAttempts ?? 3})
    RETURNING *
  `;
  return fromRaw(rows[0] as RawJobRow);
}

export type ClaimInput = {
  queue: string;
  consumer: string;
  batchSize?: number;
};

/**
 * Atomically claims pending jobs whose run_at has passed. FOR UPDATE SKIP
 * LOCKED guarantees two consumers never claim the same job.
 */
export async function claimJobs(
  sql: SqlClient,
  input: ClaimInput,
): Promise<JobRow[]> {
  const rows = await sql`
    UPDATE jobs SET status = 'claimed', claimed_by = ${input.consumer},
                    claimed_at = now()
    WHERE id IN (
      SELECT id FROM jobs
      WHERE queue = ${input.queue} AND status = 'pending' AND run_at <= now()
      ORDER BY created_at ASC
      LIMIT ${input.batchSize ?? 10}
      FOR UPDATE SKIP LOCKED
    )
    RETURNING *
  `;
  return (rows as unknown as RawJobRow[]).map(fromRaw);
}

export async function completeJob(
  sql: SqlClient,
  jobId: string,
  expectedClaimedBy?: string,
): Promise<boolean> {
  const rows = await sql`
    UPDATE jobs SET status = 'done', completed_at = now()
    WHERE id = ${jobId} AND status = 'claimed'
      AND (${expectedClaimedBy ?? null}::text IS NULL OR claimed_by = ${expectedClaimedBy ?? null})
    RETURNING id
  `;
  return rows.length > 0;
}

/**
 * Fails a claimed job. Retries with exponential backoff until
 * max_attempts is reached, then moves to dead.
 */
export async function failJob(
  sql: SqlClient,
  jobId: string,
  error: string,
  backoffBaseSeconds = 5,
  expectedClaimedBy?: string,
): Promise<JobRow | null> {
  const rows = await sql`
    UPDATE jobs
    SET attempts = attempts + 1,
        last_error = ${error},
        status = CASE
          WHEN attempts + 1 >= max_attempts THEN 'dead'::job_status
          ELSE 'pending'::job_status
        END,
        run_at = CASE
          WHEN attempts + 1 >= max_attempts THEN run_at
          ELSE now() + make_interval(secs => ${backoffBaseSeconds}::int * power(2, attempts)::int)
        END,
        claimed_by = NULL,
        claimed_at = NULL
    WHERE id = ${jobId} AND status = 'claimed'
      AND (${expectedClaimedBy ?? null}::text IS NULL OR claimed_by = ${expectedClaimedBy ?? null})
    RETURNING *
  `;
  const row = (rows as unknown as RawJobRow[])[0];
  return row ? fromRaw(row) : null;
}

/**
 * Returns jobs whose visibility timeout expired (consumer died without
 * completing) back to pending.
 */
export async function reclaimStaleJobs(
  sql: SqlClient,
  visibilityTimeoutSeconds: number,
): Promise<number> {
  const rows = await sql`
    UPDATE jobs SET status = 'pending', claimed_by = NULL, claimed_at = NULL,
                    last_error = 'visibility timeout expired'
    WHERE status = 'claimed' AND claimed_at < now() - make_interval(secs => ${visibilityTimeoutSeconds}::int)
    RETURNING id
  `;
  return (rows as unknown as Array<{ id: string }>).length;
}
