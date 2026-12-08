import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import {
  canonicalize,
  scopeWindowIsValid,
  type ScopeDocument,
} from "@warden/shared";

export type SigningKeyPair = {
  privateKeyPem: string;
  publicKeyPem: string;
};

export function generateSigningKeyPair(): SigningKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

export function signScope(doc: ScopeDocument, privateKeyPem: string): string {
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error("scope signing requires an Ed25519 private key");
  }
  const data = Buffer.from(canonicalize(doc), "utf8");
  const signature = cryptoSign(null, data, key);
  return signature.toString("base64");
}

export type ScopeVerification =
  | { valid: true; scope: ScopeDocument }
  | { valid: false; reason: string };

export function verifyScope(
  doc: ScopeDocument,
  signature: string,
  publicKeyPem: string,
  at: Date = new Date(),
): ScopeVerification {
  const key = createPublicKey(publicKeyPem);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error("scope verification requires an Ed25519 public key");
  }
  let signatureBytes: Buffer;
  try {
    signatureBytes = Buffer.from(signature, "base64");
  } catch {
    return { valid: false, reason: "signature is not valid base64" };
  }
  const data = Buffer.from(canonicalize(doc), "utf8");
  const signatureOk = cryptoVerify(null, data, key, signatureBytes);
  if (!signatureOk) {
    return { valid: false, reason: "signature does not match scope document" };
  }
  if (!scopeWindowIsValid(doc, at)) {
    return { valid: false, reason: "scope window is not active" };
  }
  return { valid: true, scope: doc };
}
