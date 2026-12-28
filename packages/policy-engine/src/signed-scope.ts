import type { ScopeDocument } from "@warden/shared";
import { verifyScope } from "./scope";

export type StoredScope = {
  id: string;
  signature: string;
  document: ScopeDocument | null;
};

export type ScopeSelection = {
  scope?: ScopeDocument;
  error?: string;
};

export function selectActiveScope(
  scopes: StoredScope[],
  customerId: string,
  publicKeyPem: string,
): ScopeSelection {
  for (const scope of scopes) {
    if (!scope.document) continue;
    const verification = verifyScope(
      scope.document,
      scope.signature,
      publicKeyPem,
    );
    if (!verification.valid) {
      return { error: `invalid signed scope: ${verification.reason}` };
    }
    if (
      verification.scope.scopeId !== scope.id ||
      verification.scope.customerId !== customerId
    ) {
      return { error: "signed scope identity mismatch" };
    }
    return { scope: verification.scope };
  }
  return {};
}
