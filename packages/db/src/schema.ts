import {
  bigserial,
  boolean,
  index,
  integer,
  jsonb,
  pgEnum,
  pgTable,
  primaryKey,
  smallint,
  text,
  timestamp,
  uniqueIndex,
  uuid,
  varchar,
} from "drizzle-orm/pg-core";

export const incidentStateEnum = pgEnum("incident_state", [
  "new",
  "investigating",
  "contained",
  "remediating",
  "closed",
]);

export const policyDecisionEnum = pgEnum("policy_decision", [
  "allow",
  "approve",
  "deny",
]);

export const jobStatusEnum = pgEnum("job_status", [
  "pending",
  "claimed",
  "done",
  "dead",
]);

export const jobs = pgTable(
  "jobs",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    queue: varchar("queue", { length: 100 }).notNull(),
    type: varchar("type", { length: 100 }).notNull(),
    payload: jsonb("payload").notNull(),
    status: jobStatusEnum("status").notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    maxAttempts: integer("max_attempts").notNull().default(3),
    runAt: timestamp("run_at", { withTimezone: true }).notNull().defaultNow(),
    claimedBy: varchar("claimed_by", { length: 200 }),
    claimedAt: timestamp("claimed_at", { withTimezone: true }),
    completedAt: timestamp("completed_at", { withTimezone: true }),
    lastError: text("last_error"),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index("jobs_queue_status_idx").on(t.queue, t.status, t.runAt),
  ],
);

export const customers = pgTable("customers", {
  id: uuid("id").primaryKey().defaultRandom(),
  name: varchar("name", { length: 200 }).notNull(),
  region: varchar("region", { length: 50 }).notNull(),
  complianceProfile: text("compliance_profile"),
  createdAt: timestamp("created_at", { withTimezone: true })
    .notNull()
    .defaultNow(),
});

export const assets = pgTable(
  "assets",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    customerId: uuid("customer_id")
      .notNull()
      .references(() => customers.id, { onDelete: "cascade" }),
    type: varchar("type", { length: 100 }).notNull(),
    name: varchar("name", { length: 200 }).notNull(),
    owner: varchar("owner", { length: 200 }),
    criticality: integer("criticality").notNull().default(0),
    inScope: boolean("in_scope").notNull().default(false),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [index("assets_customer_idx").on(t.customerId)],
);

export const scopes = pgTable(
  "scopes",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    customerId: uuid("customer_id")
      .notNull()
      .references(() => customers.id, { onDelete: "cascade" }),
    signature: text("signature").notNull(),
    document: jsonb("document"),
    allowedTechniques: text("allowed_techniques").array().notNull().default([]),
    windowStart: timestamp("window_start", { withTimezone: true }).notNull(),
    windowEnd: timestamp("window_end", { withTimezone: true }).notNull(),
    approver: varchar("approver", { length: 200 }).notNull(),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [index("scopes_customer_idx").on(t.customerId)],
);

export const scopeAssets = pgTable(
  "scope_assets",
  {
    scopeId: uuid("scope_id")
      .notNull()
      .references(() => scopes.id, { onDelete: "cascade" }),
    assetId: uuid("asset_id")
      .notNull()
      .references(() => assets.id, { onDelete: "cascade" }),
  },
  (t) => [primaryKey({ columns: [t.scopeId, t.assetId] })],
);

export const events = pgTable(
  "events",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    customerId: uuid("customer_id")
      .notNull()
      .references(() => customers.id, { onDelete: "cascade" }),
    source: varchar("source", { length: 100 }).notNull(),
    sourceEventId: varchar("source_event_id", { length: 300 }).notNull(),
    occurredAt: timestamp("occurred_at", { withTimezone: true }).notNull(),
    payload: jsonb("payload").notNull(),
    rawReference: text("raw_reference"),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index("events_customer_idx").on(t.customerId),
    uniqueIndex("events_dedup_idx").on(t.customerId, t.source, t.sourceEventId),
    index("events_occurred_idx").on(t.occurredAt),
  ],
);

export const incidents = pgTable(
  "incidents",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    customerId: uuid("customer_id")
      .notNull()
      .references(() => customers.id, { onDelete: "cascade" }),
    state: incidentStateEnum("state").notNull().default("new"),
    severity: smallint("severity").notNull().default(0),
    hypothesis: text("hypothesis"),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index("incidents_customer_idx").on(t.customerId),
    index("incidents_state_idx").on(t.state),
  ],
);

export const incidentEvents = pgTable(
  "incident_events",
  {
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "cascade" }),
    eventId: uuid("event_id")
      .notNull()
      .references(() => events.id, { onDelete: "cascade" }),
  },
  (t) => [primaryKey({ columns: [t.incidentId, t.eventId] })],
);

export const incidentTimeline = pgTable(
  "incident_timeline",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    incidentId: uuid("incident_id")
      .notNull()
      .references(() => incidents.id, { onDelete: "cascade" }),
    kind: varchar("kind", { length: 50 }).notNull(),
    body: jsonb("body").notNull(),
    at: timestamp("at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [index("incident_timeline_incident_idx").on(t.incidentId)],
);

export const actions = pgTable(
  "actions",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    customerId: uuid("customer_id")
      .notNull()
      .references(() => customers.id, { onDelete: "cascade" }),
    incidentId: uuid("incident_id").references(() => incidents.id, {
      onDelete: "set null",
    }),
    agent: varchar("agent", { length: 50 }).notNull(),
    tool: varchar("tool", { length: 200 }).notNull(),
    args: jsonb("args").notNull(),
    tier: smallint("tier").notNull(),
    policyDecision: policyDecisionEnum("policy_decision").notNull(),
    policyReason: text("policy_reason").notNull(),
    approver: varchar("approver", { length: 200 }),
    result: jsonb("result"),
    rollback: jsonb("rollback"),
    decidedAt: timestamp("decided_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
    executedAt: timestamp("executed_at", { withTimezone: true }),
  },
  (t) => [
    index("actions_customer_idx").on(t.customerId),
    index("actions_incident_idx").on(t.incidentId),
  ],
);

export const findings = pgTable(
  "findings",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    customerId: uuid("customer_id")
      .notNull()
      .references(() => customers.id, { onDelete: "cascade" }),
    scopeId: uuid("scope_id").references(() => scopes.id, {
      onDelete: "set null",
    }),
    incidentId: uuid("incident_id").references(() => incidents.id, {
      onDelete: "set null",
    }),
    technique: varchar("technique", { length: 100 }).notNull(),
    severity: smallint("severity").notNull().default(0),
    summary: text("summary").notNull(),
    evidence: jsonb("evidence").notNull(),
    remediation: text("remediation"),
    detectedByDetector: boolean("detected_by_detector"),
    createdAt: timestamp("created_at", { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index("findings_customer_idx").on(t.customerId),
    index("findings_scope_idx").on(t.scopeId),
  ],
);

export const auditEntries = pgTable(
  "audit_entries",
  {
    seq: bigserial("seq", { mode: "number" }).primaryKey(),
    customerId: uuid("customer_id").references(() => customers.id, {
      onDelete: "restrict",
    }),
    kind: varchar("kind", { length: 50 }).notNull(),
    payload: jsonb("payload").notNull(),
    previousHash: varchar("previous_hash", { length: 64 }).notNull(),
    hash: varchar("hash", { length: 64 }).notNull(),
    at: timestamp("at", { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    uniqueIndex("audit_entries_hash_idx").on(t.hash),
    index("audit_entries_customer_idx").on(t.customerId),
  ],
);
