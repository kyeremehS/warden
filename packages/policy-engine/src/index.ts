import type {
  Action,
  Asset,
  Scope,
  ToolCall,
} from "@warden/shared";

export * from "./scope.js";

export type { Action, Asset, Scope, ToolCall };

export type PolicyVerdict =
  | { decision: "allow"; reason: string }
  | { decision: "approve"; approver: string; reason: string }
  | { decision: "deny"; reason: string };

export function evaluate(_call: ToolCall, _scope: Scope, _asset?: Asset): PolicyVerdict {
  throw new Error("policy engine: not implemented");
}
