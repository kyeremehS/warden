import { test } from "node:test";
import assert from "node:assert/strict";
import type { ScopeDocument } from "@warden/shared";
import {
  generateSigningKeyPair,
  signScope,
} from "../src/scope.js";
import {
  selectActiveScope,
  type StoredScope,
} from "../src/signed-scope.js";

const CUSTOMER_ID = "22222222-2222-2222-2222-222222222222";

function makeScope(scopeId: string): ScopeDocument {
  return {
    scopeId,
    customerId: CUSTOMER_ID,
    allowedAssets: ["33333333-3333-3333-3333-333333333333"],
    allowedTechniques: ["T1046"],
    windowStart: new Date(Date.now() - 60_000).toISOString(),
    windowEnd: new Date(Date.now() + 60_000).toISOString(),
    approver: "approver@example.com",
    issuedAt: new Date().toISOString(),
  };
}

function storedScope(
  doc: ScopeDocument,
  privateKeyPem: string,
): StoredScope {
  return {
    id: doc.scopeId,
    document: doc,
    signature: signScope(doc, privateKeyPem),
  };
}

test("legacy unsigned scopes are skipped for an older valid signed scope", () => {
  const { privateKeyPem, publicKeyPem } = generateSigningKeyPair();
  const valid = makeScope("older");
  const selection = selectActiveScope(
    [
      { id: "legacy", signature: "pending", document: null },
      storedScope(valid, privateKeyPem),
    ],
    CUSTOMER_ID,
    publicKeyPem,
  );
  assert.deepEqual(selection.scope, valid);
  assert.equal(selection.error, undefined);
});

test("an invalid signed scope fails closed instead of falling back", () => {
  const { privateKeyPem, publicKeyPem } = generateSigningKeyPair();
  const invalid = makeScope("invalid");
  const stored = storedScope(invalid, privateKeyPem);
  stored.document = {
    ...invalid,
    allowedAssets: ["99999999-9999-9999-9999-999999999999"],
  };
  const valid = makeScope("older");
  const selection = selectActiveScope(
    [stored, storedScope(valid, privateKeyPem)],
    CUSTOMER_ID,
    publicKeyPem,
  );
  assert.match(selection.error ?? "", /invalid signed scope/);
  assert.equal(selection.scope, undefined);
});

test("signed scope identity must match the row and request customer", () => {
  const { privateKeyPem, publicKeyPem } = generateSigningKeyPair();
  const doc = makeScope("scope");
  const selection = selectActiveScope(
    [storedScope(doc, privateKeyPem)],
    "55555555-5555-5555-5555-555555555555",
    publicKeyPem,
  );
  assert.equal(selection.error, "signed scope identity mismatch");
});

test("no usable scope returns no scope and no error", () => {
  const { publicKeyPem } = generateSigningKeyPair();
  assert.deepEqual(
    selectActiveScope(
      [{ id: "legacy", signature: "pending", document: null }],
      CUSTOMER_ID,
      publicKeyPem,
    ),
    {},
  );
});
