export type RawRecord = {
  sourceEventId: string;
  occurredAt: Date;
  payload: unknown;
};

export type Fetcher = () => Promise<RawRecord[]>;

export type NormalizedEvent = {
  sourceEventId: string;
  occurredAt: Date;
  payload: {
    actor: string | null;
    action: string;
    resource: string | null;
    sourceIp: string | null;
    outcome: string | null;
  };
};

type LooseRecord = Record<string, unknown>;

function str(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

/**
 * Cloud audit log normalization. Accepts the common GCP/AWS audit log shape:
 * { event_id | insertId, timestamp | eventTime, actor | principalEmail,
 *   action | eventName, resource, src_ip | sourceIPAddress, result | status }.
 * Unknown extra fields are dropped: only normalized fields are stored.
 */
export function normalizeCloudAuditRecord(raw: LooseRecord): NormalizedEvent | null {
  const sourceEventId =
    str(raw["event_id"]) ?? str(raw["insertId"]) ?? str(raw["eventId"]);
  const occurredAtRaw =
    str(raw["timestamp"]) ?? str(raw["eventTime"]) ?? str(raw["time"]);
  const action = str(raw["action"]) ?? str(raw["eventName"]);
  if (!sourceEventId || !occurredAtRaw || !action) return null;
  const occurredAt = new Date(occurredAtRaw);
  if (Number.isNaN(occurredAt.getTime())) return null;

  return {
    sourceEventId,
    occurredAt,
    payload: {
      actor: str(raw["actor"]) ?? str(raw["principalEmail"]) ?? str(raw["user"]),
      action,
      resource: str(raw["resource"]),
      sourceIp: str(raw["src_ip"]) ?? str(raw["sourceIPAddress"]),
      outcome: str(raw["result"]) ?? str(raw["status"]),
    },
  };
}

/**
 * Identity provider normalization. Accepts the common Okta/Entra shape:
 * { event_id | eventId | uuid, time | publishedAt | created,
 *   actor | user | principal, event_type | eventType | activity,
 *   ip | ipAddress, outcome | status | result }.
 */
export function normalizeIdentityProviderRecord(raw: LooseRecord): NormalizedEvent | null {
  const sourceEventId =
    str(raw["event_id"]) ?? str(raw["eventId"]) ?? str(raw["uuid"]);
  const occurredAtRaw =
    str(raw["time"]) ?? str(raw["publishedAt"]) ?? str(raw["created"]);
  const action = str(raw["event_type"]) ?? str(raw["eventType"]) ?? str(raw["activity"]);
  if (!sourceEventId || !occurredAtRaw || !action) return null;
  const occurredAt = new Date(occurredAtRaw);
  if (Number.isNaN(occurredAt.getTime())) return null;

  return {
    sourceEventId,
    occurredAt,
    payload: {
      actor: str(raw["actor"]) ?? str(raw["user"]) ?? str(raw["principal"]),
      action,
      resource: str(raw["resource"]),
      sourceIp: str(raw["ip"]) ?? str(raw["ipAddress"]),
      outcome: str(raw["outcome"]) ?? str(raw["status"]) ?? str(raw["result"]),
    },
  };
}
