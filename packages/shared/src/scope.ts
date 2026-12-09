export type ScopeDocument = {
  scopeId: string;
  customerId: string;
  allowedAssets: string[];
  allowedTechniques: string[];
  windowStart: string;
  windowEnd: string;
  approver: string;
  issuedAt: string;
};

type Json = string | number | boolean | null | Json[] | { [key: string]: Json };

function sortKeys(value: Json): Json {
  if (Array.isArray(value)) {
    return value.map(sortKeys);
  }
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return Object.fromEntries(entries.map(([k, v]) => [k, sortKeys(v as Json)]));
  }
  return value;
}

export function canonicalize(doc: ScopeDocument): string {
  return JSON.stringify(sortKeys(doc as unknown as Json));
}

export function scopeWindowIsValid(doc: ScopeDocument, at: Date = new Date()): boolean {
  const start = Date.parse(doc.windowStart);
  const end = Date.parse(doc.windowEnd);
  if (Number.isNaN(start) || Number.isNaN(end)) return false;
  if (end <= start) return false;
  const t = at.getTime();
  return t >= start && t <= end;
}

export function scopeCoversAsset(doc: ScopeDocument, assetId: string): boolean {
  return doc.allowedAssets.includes(assetId);
}

export function scopeCoversTechnique(doc: ScopeDocument, technique: string): boolean {
  return doc.allowedTechniques.includes(technique);
}
