import {
  evaluate,
  type PolicyInput,
  type PolicyVerdict,
  type RateLimits,
} from "@warden/policy-engine";
import type { ScopeDocument } from "@warden/shared";

export type GatewayAsset = {
  id: string;
  criticality: number;
  customerId: string;
  preAuthorized?: boolean;
};

export type GatewayAction = {
  agent: string;
  tool: string;
  args: Record<string, unknown>;
  incidentId?: string;
};

export type GatewayScopeState = {
  scope: ScopeDocument;
  revoked: boolean;
};

export type AuditSink = {
  record(entry: {
    customerId: string | null;
    kind: string;
    payload: unknown;
  }): Promise<void>;
};

export type ToolHandler = (args: Record<string, unknown>) => Promise<unknown>;

export type GatewayDecision = {
  verdict: PolicyVerdict;
  executed: boolean;
  result?: unknown;
  rollback?: unknown;
};

export type GatewayContext = {
  customerId: string;
  scopeState: {
    scope: ScopeDocument;
    revoked: boolean;
  };
  asset?: GatewayAsset;
  rateLimits?: RateLimits;
};

export class ToolGateway {
  private readonly handlers: Map<string, ToolHandler>;
  private readonly auditSink: AuditSink;

  constructor(handlers: Map<string, ToolHandler>, auditSink: AuditSink) {
    this.handlers = handlers;
    this.auditSink = auditSink;
  }

  async execute(
    action: GatewayAction,
    ctx: GatewayContext,
  ): Promise<GatewayDecision> {
    const policyInput: PolicyInput = {
      agent: action.agent,
      customerId: ctx.customerId,
      tool: action.tool,
      args: action.args,
      ...(action.incidentId !== undefined ? { incidentId: action.incidentId } : {}),
      scope: ctx.scopeState.scope,
      scopeRevoked: ctx.scopeState.revoked,
      ...(ctx.asset
        ? {
            asset: {
              id: ctx.asset.id,
              criticality: ctx.asset.criticality,
              customerId: ctx.asset.customerId,
            },
            assetPreAuthorized: ctx.asset.preAuthorized,
          }
        : {}),
      ...(ctx.rateLimits !== undefined ? { rateLimits: ctx.rateLimits } : {}),
    };

    const verdict = evaluate(policyInput);

    await this.auditSink.record({
      customerId: ctx.customerId,
      kind: "policy.decision",
      payload: {
        agent: action.agent,
        tool: action.tool,
        decision: verdict.decision,
        reason: verdict.reason,
        tier: verdict.tier,
        incidentId: action.incidentId ?? null,
      },
    });

    if (verdict.decision !== "allow") {
      return { verdict, executed: false };
    }

    const handler = this.handlers.get(action.tool);
    if (!handler) {
      return {
        verdict,
        executed: false,
        result: `no handler registered for tool: ${action.tool}`,
      };
    }

    const result = await handler(action.args);
    const rollback = buildRollback(action.tool, action.args);

    await this.auditSink.record({
      customerId: ctx.customerId,
      kind: "action.executed",
      payload: {
        agent: action.agent,
        tool: action.tool,
        incidentId: action.incidentId ?? null,
        rollback: rollback ?? null,
      },
    });

    return { verdict, executed: true, result, rollback };
  }
}

/**
 * Rollback instructions for reversible actions. Stored with the executed
 * action so every T1/T2 action can be undone.
 */
export function buildRollback(
  tool: string,
  args: Record<string, unknown>,
): Record<string, unknown> | null {
  switch (tool) {
    case "block_ip":
      return { tool: "unblock_ip", args: { ip: args["ip"] } };
    case "revoke_token":
      return { tool: "reissue_token", args: { userId: args["userId"] } };
    case "rotate_key":
      return { tool: "restore_key", args: { keyId: args["keyId"] } };
    case "add_monitoring":
      return { tool: "remove_monitoring", args: { target: args["target"] } };
    case "isolate_host":
      return { tool: "unisolate_host", args: { hostId: args["hostId"] } };
    case "disable_account":
      return { tool: "enable_account", args: { userId: args["userId"] } };
    case "quarantine_email":
      return { tool: "release_email", args: { messageId: args["messageId"] } };
    default:
      return null;
  }
}
