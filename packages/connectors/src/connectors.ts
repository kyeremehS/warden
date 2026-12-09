import type postgres from "postgres";
import type { Fetcher } from "./normalize.js";
import {
  normalizeCloudAuditRecord,
  normalizeIdentityProviderRecord,
} from "./normalize.js";
import { runConnector, type ConnectorResult } from "./ingest.js";

export type ConnectorRun = (sql: postgres.Sql, customerId: string) => Promise<ConnectorResult>;

export type CloudAuditLogConnector = {
  readonly source: "cloud-audit";
  run: ConnectorRun;
};

export function cloudAuditLogConnector(fetcher: Fetcher): CloudAuditLogConnector {
  return {
    source: "cloud-audit",
    async run(sql, customerId) {
      return runConnector(sql, {
        customerId,
        source: "cloud-audit",
        fetcher,
        normalize: normalizeCloudAuditRecord,
      });
    },
  };
}

export type IdentityProviderConnector = {
  readonly source: "identity-provider";
  run: ConnectorRun;
};

export function identityProviderConnector(fetcher: Fetcher): IdentityProviderConnector {
  return {
    source: "identity-provider",
    async run(sql, customerId) {
      return runConnector(sql, {
        customerId,
        source: "identity-provider",
        fetcher,
        normalize: normalizeIdentityProviderRecord,
      });
    },
  };
}
