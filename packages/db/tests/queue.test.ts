import { test } from "node:test";
import assert from "node:assert/strict";
import postgres from "postgres";
import {
  claimJobs,
  completeJob,
  enqueueJob,
  failJob,
  reclaimStaleJobs,
} from "../src/queue.js";

const URL = process.env.DATABASE_URL ?? "postgres://warden:warden@localhost:5433/warden";

async function clean(sql: postgres.Sql) {
  await sql`DELETE FROM jobs WHERE queue LIKE 'test-%'`;
}

test("enqueue, claim, complete lifecycle", async () => {
  const sql = postgres(URL, { max: 2 });
  try {
    await clean(sql);
    const job = await enqueueJob(sql, {
      queue: "test-lifecycle",
      type: "triage",
      payload: { eventId: "e-1" },
    });
    assert.equal(job.status, "pending");

    const claimed = await claimJobs(sql, { queue: "test-lifecycle", consumer: "worker-1" });
    assert.equal(claimed.length, 1);
    assert.equal(claimed[0].id, job.id);
    assert.equal(claimed[0].status, "claimed");

    const claimedAgain = await claimJobs(sql, { queue: "test-lifecycle", consumer: "worker-2" });
    assert.equal(claimedAgain.length, 0, "claimed jobs must not be re-claimed");

    await completeJob(sql, job.id);
    const afterComplete = await claimJobs(sql, { queue: "test-lifecycle", consumer: "worker-2" });
    assert.equal(afterComplete.length, 0, "done jobs must not be claimed");
  } finally {
    await clean(sql);
    await sql.end();
  }
});

test("concurrent consumers never claim the same job", async () => {
  const sql = postgres(URL, { max: 10 });
  try {
    await clean(sql);
    for (let i = 0; i < 20; i++) {
      await enqueueJob(sql, {
        queue: "test-concurrent",
        type: "triage",
        payload: { i },
      });
    }
    const consumers = ["c1", "c2", "c3", "c4"];
    const results = await Promise.all(
      consumers.map((consumer) =>
        claimJobs(sql, { queue: "test-concurrent", consumer, batchSize: 10 }),
      ),
    );
    const allIds = results.flat().map((j) => j.id);
    assert.equal(allIds.length, 20);
    assert.equal(new Set(allIds).size, 20, "no job may be claimed twice");
  } finally {
    await clean(sql);
    await sql.end();
  }
});

test("failed jobs retry with backoff then go dead", async () => {
  const sql = postgres(URL, { max: 2 });
  try {
    await clean(sql);
    const job = await enqueueJob(sql, {
      queue: "test-retry",
      type: "triage",
      payload: {},
      maxAttempts: 2,
    });
    await claimJobs(sql, { queue: "test-retry", consumer: "w" });

    const afterFirst = await failJob(sql, job.id, "boom", 0);
    assert.equal(afterFirst?.status, "pending");
    assert.equal(afterFirst?.attempts, 1);
    assert.match(afterFirst?.lastError ?? "", /boom/);

    const claimed = await claimJobs(sql, { queue: "test-retry", consumer: "w" });
    assert.equal(claimed.length, 1, "backoff 0 seconds makes it immediately claimable");

    const afterSecond = await failJob(sql, claimed[0].id, "boom again");
    assert.equal(afterSecond?.status, "dead");
    assert.equal(afterSecond?.attempts, 2);

    const none = await claimJobs(sql, { queue: "test-retry", consumer: "w" });
    assert.equal(none.length, 0, "dead jobs are never claimed");
  } finally {
    await clean(sql);
    await sql.end();
  }
});

test("jobs are not claimable before run_at", async () => {
  const sql = postgres(URL, { max: 2 });
  try {
    await clean(sql);
    await enqueueJob(sql, {
      queue: "test-delayed",
      type: "triage",
      payload: {},
      runAt: new Date(Date.now() + 60_000),
    });
    const claimed = await claimJobs(sql, { queue: "test-delayed", consumer: "w" });
    assert.equal(claimed.length, 0);
  } finally {
    await clean(sql);
    await sql.end();
  }
});

test("stale consumer cannot complete a job re-claimed by another consumer", async () => {
  const sql = postgres(URL, { max: 2 });
  try {
    await clean(sql);
    const job = await enqueueJob(sql, {
      queue: "test-aba",
      type: "triage",
      payload: {},
    });
    await claimJobs(sql, { queue: "test-aba", consumer: "worker-a" });
    await sql`
      UPDATE jobs SET claimed_at = now() - interval '10 minutes'
      WHERE id = ${job.id}
    `;
    await reclaimStaleJobs(sql, 300);
    await claimJobs(sql, { queue: "test-aba", consumer: "worker-b" });

    const completedByStale = await completeJob(sql, job.id, "worker-a");
    assert.equal(completedByStale, false);

    const failedByStale = await failJob(sql, job.id, "stale", 0, "worker-a");
    assert.equal(failedByStale, null);

    const completedByOwner = await completeJob(sql, job.id, "worker-b");
    assert.equal(completedByOwner, true);
  } finally {
    await clean(sql);
    await sql.end();
  }
});

test("stale claimed jobs are reclaimed", async () => {
  const sql = postgres(URL, { max: 2 });
  try {
    await clean(sql);
    const job = await enqueueJob(sql, {
      queue: "test-stale",
      type: "triage",
      payload: {},
    });
    await claimJobs(sql, { queue: "test-stale", consumer: "dead-worker" });
    await sql`
      UPDATE jobs SET claimed_at = now() - interval '10 minutes'
      WHERE id = ${job.id}
    `;

    const reclaimed = await reclaimStaleJobs(sql, 300);
    assert.equal(reclaimed, 1);

    const reclaimedAgain = await claimJobs(sql, { queue: "test-stale", consumer: "w" });
    assert.equal(reclaimedAgain.length, 1);
  } finally {
    await clean(sql);
    await sql.end();
  }
});
