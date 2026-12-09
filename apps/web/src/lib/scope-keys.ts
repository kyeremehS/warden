import { createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

type DevKeys = { privateKeyPem: string; publicKeyPem: string };

let cached: DevKeys | undefined;

/**
 * Scope signing keys for the dev dashboard. In production these come from
 * the managed secret store / KMS. In dev we persist a generated keypair to
 * .dev-keys.json (gitignored) so signatures stay stable across restarts.
 */
export function signingKeys(): DevKeys {
  if (process.env.SCOPE_SIGNING_KEY && process.env.SCOPE_VERIFY_KEY) {
    return {
      privateKeyPem: process.env.SCOPE_SIGNING_KEY,
      publicKeyPem: process.env.SCOPE_VERIFY_KEY,
    };
  }
  if (cached) return cached;

  const path = join(process.cwd(), ".dev-keys.json");
  if (existsSync(path)) {
    cached = JSON.parse(readFileSync(path, "utf8")) as DevKeys;
    return cached;
  }
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  cached = {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
  writeFileSync(path, JSON.stringify(cached));
  return cached;
}

export function verifyKeys(): string {
  return signingKeys().publicKeyPem;
}

export function assertKeyUsable(): void {
  const key = createPublicKey(signingKeys().publicKeyPem);
  createPrivateKey(signingKeys().privateKeyPem);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error("scope signing key must be Ed25519");
  }
}
