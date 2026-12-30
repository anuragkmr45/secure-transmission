import {
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
} from "node:crypto";
import {
  canonicalJson,
  decodeBase64Url,
  parseCanonicalJsonBytes,
} from "./canonical-json.mjs";
import { SignatureError, ValidationError } from "./errors.mjs";
import {
  assertExactKeys,
  normalizeSnapshotOptions,
  validateKeyId,
  validateSnapshot,
  validateTimestamp,
} from "./schema.mjs";

export const SIGNATURE_CONTEXT = Buffer.from(
  "SecureTransmission Gateway Policy Snapshot v1\0",
  "utf8",
);

export function validateKeyring(value, nowMs = Date.now()) {
  assertExactKeys(value, ["keys", "schemaVersion"], "keyring");
  if (value.schemaVersion !== 1 || !Array.isArray(value.keys)) {
    throw new ValidationError(
      "keyring must have schemaVersion 1 and a keys array",
    );
  }
  if (value.keys.length === 0 || value.keys.length > 128) {
    throw new ValidationError("keyring must contain between 1 and 128 keys");
  }

  const result = new Map();
  for (const [index, entry] of value.keys.entries()) {
    const name = `keyring.keys[${index}]`;
    assertExactKeys(
      entry,
      ["algorithm", "keyId", "notAfter", "notBefore", "publicKeyPem"],
      name,
    );
    const keyId = validateKeyId(entry.keyId, `${name}.keyId`);
    if (result.has(keyId)) {
      throw new ValidationError(`duplicate keyring keyId: ${keyId}`);
    }
    if (entry.algorithm !== "Ed25519") {
      throw new ValidationError(`${name}.algorithm must be Ed25519`);
    }
    const notBeforeMs = validateTimestamp(entry.notBefore, `${name}.notBefore`);
    const notAfterMs = validateTimestamp(entry.notAfter, `${name}.notAfter`);
    if (notAfterMs <= notBeforeMs) {
      throw new ValidationError(`${name} validity window is empty`);
    }
    if (typeof entry.publicKeyPem !== "string") {
      throw new ValidationError(`${name}.publicKeyPem must be a string`);
    }
    let publicKey;
    try {
      publicKey = createPublicKey(entry.publicKeyPem);
    } catch (error) {
      throw new ValidationError(`${name}.publicKeyPem is invalid`, {
        cause: error,
      });
    }
    if (publicKey.asymmetricKeyType !== "ed25519") {
      throw new ValidationError(`${name} is not an Ed25519 public key`);
    }
    result.set(keyId, Object.freeze({
      keyId,
      publicKey,
      notBeforeMs,
      notAfterMs,
    }));
  }
  return result;
}

export function validateTrustedKeyring(value) {
  if (!(value instanceof Map) || value.size < 1 || value.size > 128) {
    throw new ValidationError("trusted keyring must contain between 1 and 128 keys");
  }
  for (const [keyId, entry] of value.entries()) {
    assertExactKeys(
      entry,
      ["keyId", "notAfterMs", "notBeforeMs", "publicKey"],
      "trusted keyring entry",
    );
    const validatedKeyId = validateKeyId(keyId, "trusted keyring keyId");
    if (
      entry.keyId !== validatedKeyId ||
      !Number.isSafeInteger(entry.notBeforeMs) ||
      entry.notBeforeMs < 0 ||
      !Number.isSafeInteger(entry.notAfterMs) ||
      entry.notAfterMs <= entry.notBeforeMs ||
      entry.publicKey?.asymmetricKeyType !== "ed25519"
    ) {
      throw new ValidationError("trusted keyring entry is invalid");
    }
  }
  return value;
}

export function snapshotTrustedKeyring(value) {
  validateTrustedKeyring(value);
  return new Map([...value.entries()].map(([keyId, entry]) => [
    keyId,
    Object.freeze({
      keyId: entry.keyId,
      publicKey: entry.publicKey,
      notBeforeMs: entry.notBeforeMs,
      notAfterMs: entry.notAfterMs,
    }),
  ]));
}

export function verifySignedSnapshot(
  envelope,
  keyring,
  snapshotOptions,
) {
  const normalizedSnapshotOptions = normalizeSnapshotOptions(snapshotOptions);
  assertExactKeys(
    envelope,
    ["algorithm", "format", "keyId", "payload", "signature"],
    "envelope",
  );
  if (envelope.format !== "secure-transmission.gateway-policy.v1") {
    throw new ValidationError("envelope.format is unsupported");
  }
  if (envelope.algorithm !== "Ed25519") {
    throw new ValidationError("envelope.algorithm must be Ed25519");
  }
  const keyId = validateKeyId(envelope.keyId, "envelope.keyId");
  const trustedKeyring = validateTrustedKeyring(keyring);
  const trustedKey = trustedKeyring.get(keyId);
  if (!trustedKey) {
    throw new SignatureError(`envelope keyId is not trusted: ${keyId}`);
  }
  const verificationTime = normalizedSnapshotOptions.nowMs;
  if (
    verificationTime < trustedKey.notBeforeMs ||
    verificationTime >= trustedKey.notAfterMs
  ) {
    throw new SignatureError(`trusted key is outside its validity window: ${keyId}`);
  }

  const payloadBytes = decodeBase64Url(envelope.payload, "envelope.payload", 16 * 1024 * 1024);
  const signatureBytes = decodeBase64Url(
    envelope.signature,
    "envelope.signature",
    128,
  );
  if (signatureBytes.length !== 64) {
    throw new SignatureError("Ed25519 signature must be 64 bytes");
  }
  const signedBytes = Buffer.concat([SIGNATURE_CONTEXT, payloadBytes]);
  if (!verify(null, signedBytes, trustedKey.publicKey, signatureBytes)) {
    throw new SignatureError("snapshot signature verification failed");
  }

  const payload = parseCanonicalJsonBytes(payloadBytes);
  const snapshot = validateSnapshot(payload, normalizedSnapshotOptions);
  const issuedAtMs = Date.parse(snapshot.issuedAt);
  const expiresAtMs = Date.parse(snapshot.expiresAt);
  if (
    issuedAtMs < trustedKey.notBeforeMs ||
    issuedAtMs >= trustedKey.notAfterMs ||
    expiresAtMs > trustedKey.notAfterMs
  ) {
    throw new SignatureError(
      `snapshot lifetime extends outside the signing key validity window: ${keyId}`,
    );
  }
  return snapshot;
}

export function createSignedSnapshotEnvelope(payload, keyId, privateKeyPem) {
  validateKeyId(keyId);
  const privateKey = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new ValidationError("private signing key must be Ed25519");
  }
  const payloadBytes = Buffer.from(canonicalJson(payload), "utf8");
  const signature = sign(
    null,
    Buffer.concat([SIGNATURE_CONTEXT, payloadBytes]),
    privateKey,
  );
  return {
    algorithm: "Ed25519",
    format: "secure-transmission.gateway-policy.v1",
    keyId,
    payload: payloadBytes.toString("base64url"),
    signature: signature.toString("base64url"),
  };
}
