export * from "./scope.js";

export const ActionTier = {
  ReadOnly: 0,
  Reversible: 1,
  Disruptive: 2,
  Destructive: 3,
} as const;

export type ActionTierValue = (typeof ActionTier)[keyof typeof ActionTier];

export const IncidentState = {
  New: "new",
  Investigating: "investigating",
  Contained: "contained",
  Remediating: "remediating",
  Closed: "closed",
} as const;

export type IncidentStateValue =
  (typeof IncidentState)[keyof typeof IncidentState];

export const PolicyDecision = {
  Allow: "allow",
  Approve: "approve",
  Deny: "deny",
} as const;

export type PolicyDecisionValue =
  (typeof PolicyDecision)[keyof typeof PolicyDecision];

export type Customer = {
  id: string;
  region: string;
  complianceProfile: string;
};

export type Asset = {
  id: string;
  customerId: string;
  type: string;
  owner: string;
  criticality: number;
  inScope: boolean;
};

export type Scope = {
  id: string;
  customerId: string;
  signature: string;
  allowedAssetIds: string[];
  allowedTechniques: string[];
  windowStart: string;
  windowEnd: string;
  approver: string;
};

export type Event = {
  id: string;
  customerId: string;
  source: string;
  timestamp: string;
  payload: unknown;
  rawReference: string;
};

export type ToolCall = {
  agent: string;
  tool: string;
  args: Record<string, unknown>;
};

export type Action = {
  id: string;
  incidentId: string;
  toolCall: ToolCall;
  tier: ActionTierValue;
  policyDecision: PolicyDecisionValue;
  approver?: string;
  result?: unknown;
  rollback?: string;
};
