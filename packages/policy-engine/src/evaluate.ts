import { AGENT_TOOLS, TOOL_TIERS } from "./tools";
import {
  DEFAULT_POLICY_CONFIG,
  type PolicyConfig,
  type PolicyInput,
  type PolicyVerdict,
  type RateLimits,
} from "./engine";

function budgetExhausted(limits: RateLimits | undefined): string | null {
  if (!limits) return null;
  if (limits.agent.used >= limits.agent.limit) {
    return "agent rate limit exceeded";
  }
  if (limits.customer.used >= limits.customer.limit) {
    return "customer rate limit exceeded";
  }
  if (
    limits.incident &&
    limits.incident.used >= limits.incident.limit
  ) {
    return "incident rate limit exceeded";
  }
  return null;
}

export function evaluate(input: PolicyInput): PolicyVerdict {
  const config = input.config ?? DEFAULT_POLICY_CONFIG;
  const tier = TOOL_TIERS[input.tool as keyof typeof TOOL_TIERS];

  if (tier === undefined) {
    return { decision: "deny", reason: `unknown tool: ${input.tool}`, tier: -1 };
  }

  if (tier === 3) {
    return {
      decision: "deny",
      reason: "destructive actions are denied in v1",
      tier,
    };
  }

  const allowedTools =
    AGENT_TOOLS[input.agent as keyof typeof AGENT_TOOLS] as
      | readonly string[]
      | undefined;
  if (!allowedTools) {
    return { decision: "deny", reason: `unknown agent: ${input.agent}`, tier };
  }
  if (!allowedTools.includes(input.tool)) {
    return {
      decision: "deny",
      reason: `agent ${input.agent} is not permitted to use ${input.tool}`,
      tier,
    };
  }

  if (input.scopeRevoked) {
    return { decision: "deny", reason: "scope has been revoked", tier };
  }

  if (!input.scope && tier !== 0) {
    return { decision: "deny", reason: "no signed scope supplied", tier };
  }

  if (!input.scope && !input.customerId) {
    return {
      decision: "deny",
      reason: "customer context is required for a scope-less read-only call",
      tier,
    };
  }

  if (
    input.scope &&
    input.customerId &&
    input.scope.customerId !== input.customerId
  ) {
    return {
      decision: "deny",
      reason: "scope belongs to a different customer",
      tier,
    };
  }

  if (input.scope) {
    const now = Date.now();
    const start = Date.parse(input.scope.windowStart);
    const end = Date.parse(input.scope.windowEnd);
    if (Number.isNaN(start) || Number.isNaN(end) || now < start || now > end) {
      return { decision: "deny", reason: "outside scope time window", tier };
    }
  }

  if (input.asset) {
    const customerId = input.scope?.customerId ?? input.customerId;
    if (customerId && input.asset.customerId !== customerId) {
      return {
        decision: "deny",
        reason: "asset belongs to a different customer",
        tier,
      };
    }
    if (
      input.scope &&
      !input.scope.allowedAssets.includes(input.asset.id)
    ) {
      return { decision: "deny", reason: "asset is out of scope", tier };
    }
  }

  const technique = input.args["technique"];
  if (technique !== undefined && input.scope) {
    const allowed =
      typeof technique === "string" &&
      input.scope.allowedTechniques.includes(technique);
    if (!allowed) {
      return {
        decision: "deny",
        reason:
          typeof technique === "string"
            ? `technique ${technique} not allowed by scope`
            : "technique not allowed by scope",
        tier,
      };
    }
  }

  const exhausted = budgetExhausted(input.rateLimits);
  if (exhausted) {
    return { decision: "deny", reason: exhausted, tier };
  }

  if (tier === 2) {
    if (
      input.assetPreAuthorized &&
      input.asset &&
      input.asset.criticality < config.t2CriticalityApprovalThreshold
    ) {
      return { decision: "allow", reason: "pre-authorized for asset", tier };
    }
    return {
      decision: "approve",
      reason: "disruptive action requires human approval",
      tier,
    };
  }

  if (
    tier === 1 &&
    input.asset &&
    input.asset.criticality >= config.t1CriticalityApprovalThreshold
  ) {
    return {
      decision: "approve",
      reason: "low-impact action on high-criticality asset requires approval",
      tier,
    };
  }

  return { decision: "allow", reason: "permitted by tier policy", tier };
}
