import type { ScopeDocument } from "@warden/shared";

export type PolicyConfig = {
  /** T1 actions on assets with criticality >= this value require approval. */
  t1CriticalityApprovalThreshold: number;
  /** T2 actions on assets with criticality >= this value always require
   * approval, even when pre-authorized. */
  t2CriticalityApprovalThreshold: number;
};

export const DEFAULT_POLICY_CONFIG: PolicyConfig = {
  t1CriticalityApprovalThreshold: 8,
  t2CriticalityApprovalThreshold: 10,
};

export type RateState = {
  used: number;
  limit: number;
};

export type RateLimits = {
  agent: RateState;
  customer: RateState;
  incident?: RateState;
};

export type PolicyInput = {
  agent: string;
  customerId?: string;
  tool: string;
  args: Record<string, unknown>;
  incidentId?: string;
  scope?: ScopeDocument;
  scopeRevoked?: boolean;
  asset?: { id: string; criticality: number; customerId: string };
  assetPreAuthorized?: boolean;
  rateLimits?: RateLimits;
  config?: PolicyConfig;
};

export type PolicyVerdict =
  | { decision: "allow"; reason: string; tier: number }
  | { decision: "approve"; reason: string; tier: number }
  | { decision: "deny"; reason: string; tier: number };
