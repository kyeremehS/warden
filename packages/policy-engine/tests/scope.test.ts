import { test } from "node:test";
import assert from "node:assert/strict";
import {
  generateSigningKeyPair,
  signScope,
  verifyScope,
} from "../src/scope.js";
import { canonicalize, type ScopeDocument } from "@warden/shared";

function makeScopeDoc(): ScopeDocument {
  const now = Date.now();
  return {
    scopeId: "11111111-1111-1111-1111-111111111111",
    customerId: "22222222-2222-2222-2222-222222222222",
    allowedAssets: ["33333333-3333-3333-3333-333333333333"],
    allowedTechniques: ["T1046"],
    windowStart: new Date(now - 60_000).toISOString(),
    windowEnd: new Date(now + 60_000).toISOString(),
    approver: "approver@example.com",
    issuedAt: new Date(now).toISOString(),
  };
}

test("sign then verify round-trips", () => {
  const { privateKeyPem, publicKeyPem } = generateSigningKeyPair();
  const doc = makeScopeDoc();
  const signature = signScope(doc, privateKeyPem);
  const result = verifyScope(doc, signature, publicKeyPem);
  assert.equal(result.valid, true);
});

test("canonical form is key-order independent", () => {
  const a: ScopeDocument = {
    scopeId: "s",
    customerId: "c",
    allowedAssets: [],
    allowedTechniques: [],
    windowStart: "2026-01-01T00:00:00Z",
    windowEnd: "2026-01-02T00:00:00Z",
    approver: "approver",
    issuedAt: "2026-01-01T00:00:00Z",
  };
  const b: ScopeDocument = {
    issuedAt: a.issuedAt,
    approver: a.approver,
    windowEnd: a.windowEnd,
    windowStart: a.windowStart,
    allowedTechniques: [],
    allowedAssets: [],
    customerId: a.customerId,
    scopeId: a.scopeId,
  };
  assert.equal(canonicalize(a), canonicalize(b));
});

test("tampered document fails verification", () => {
  const { privateKeyPem, publicKeyPem } = generateSigningKeyPair();
  const doc = makeScopeDoc();
  const signature = signScope(doc, privateKeyPem);
  const tampered: ScopeDocument = {
    ...doc,
    allowedAssets: ["99999999-9999-9999-9999-999999999999"],
  };
  const result = verifyScope(tampered, signature, publicKeyPem);
  assert.equal(result.valid, false);
  if (!result.valid) {
    assert.match(result.reason, /signature does not match/);
  }
});

test("wrong key fails verification", () => {
  const signer = generateSigningKeyPair();
  const other = generateSigningKeyPair();
  const doc = makeScopeDoc();
  const signature = signScope(doc, signer.privateKeyPem);
  const result = verifyScope(doc, signature, other.publicKeyPem);
  assert.equal(result.valid, false);
});

test("expired window fails verification", () => {
  const { privateKeyPem, publicKeyPem } = generateSigningKeyPair();
  const doc: ScopeDocument = {
    ...makeScopeDoc(),
    windowStart: "2020-01-01T00:00:00Z",
    windowEnd: "2020-01-02T00:00:00Z",
  };
  const signature = signScope(doc, privateKeyPem);
  const result = verifyScope(doc, signature, publicKeyPem);
  assert.equal(result.valid, false);
  if (!result.valid) {
    assert.match(result.reason, /window is not active/);
  }
});

test("end-before-start window is invalid even with valid signature", () => {
  const { privateKeyPem, publicKeyPem } = generateSigningKeyPair();
  const doc: ScopeDocument = {
    ...makeScopeDoc(),
    windowStart: "2026-06-01T00:00:00Z",
    windowEnd: "2026-05-01T00:00:00Z",
  };
  const signature = signScope(doc, privateKeyPem);
  const result = verifyScope(doc, signature, publicKeyPem);
  assert.equal(result.valid, false);
});

test("non-Ed25519 key material is rejected", () => {
  const doc = makeScopeDoc();
  assert.throws(() => signScope(doc, "not a pem"));
  assert.throws(() => verifyScope(doc, "sig", "not a pem"));
});
