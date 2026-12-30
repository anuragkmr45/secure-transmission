import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { isAbsolute } from "node:path";

export function canonicalJson(value) {
  return JSON.stringify(normalizeCanonicalValue(value));
}

export function payloadDigestSha256(value) {
  return createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
}

export function canonicalSnapshotV2SignatureInput(envelope) {
  return `secure-transmission.provider-snapshot.v2\0${canonicalJson({
    source: envelope.source,
    schemaVersion: envelope.schemaVersion,
    sourceGeneration: envelope.sourceGeneration,
    observedAt: envelope.observedAt,
    validUntil: envelope.validUntil ?? null,
    payloadDigestSha256: envelope.payloadDigestSha256,
    projectionScope: envelope.projectionScope,
    data: envelope.data,
  })}`;
}

export function createSnapshotSigner(env = process.env) {
  const enabled = env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_ENABLED === "true";
  if (!enabled) {
    return null;
  }
  const keyId = requiredIdentifier(env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_KEY_ID, "snapshot signing key ID");
  const privateKeyPem = readProtectedKeyFile(
    env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PRIVATE_KEY_FILE,
    "snapshot signing private key",
  );
  const publicKeyPem = readPublicKeyFile(
    env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PUBLIC_KEY_FILE,
    "snapshot signing public key",
  );
  const privateKey = createPrivateKey(privateKeyPem);
  const publicKey = createPublicKey(publicKeyPem);
  if (privateKey.asymmetricKeyType !== "ed25519" || publicKey.asymmetricKeyType !== "ed25519") {
    throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_INVALID", "Secure Transmission snapshot signing keys must be Ed25519");
  }
  const derived = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  const configured = publicKey.export({ type: "spki", format: "der" });
  if (!derived.equals(configured)) {
    throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_MISMATCH", "Secure Transmission snapshot signing public and private keys do not match");
  }
  const nextKeyId = optionalIdentifier(env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_NEXT_KEY_ID, "next snapshot signing key ID");
  if (nextKeyId && nextKeyId === keyId) {
    throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_PURPOSE_INVALID", "current and next snapshot signing key IDs must differ");
  }
  if (nextKeyId) {
    const nextPublicKey = createPublicKey(readPublicKeyFile(
      env.HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_NEXT_PUBLIC_KEY_FILE,
      "next snapshot signing public key",
    ));
    if (nextPublicKey.asymmetricKeyType !== "ed25519") {
      throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_INVALID", "next Secure Transmission snapshot signing key must be Ed25519");
    }
  }
  return Object.freeze({
    algorithm: "Ed25519",
    keyId,
    nextKeyId,
    signData(data, signedAt) {
      const canonical = canonicalJson(data);
      const digestSha256 = createHash("sha256").update(canonical, "utf8").digest("hex");
      return {
        algorithm: "Ed25519",
        keyId,
        digestSha256,
        value: sign(null, Buffer.from(canonical, "utf8"), privateKey).toString("base64url"),
        signedAt,
      };
    },
    signEnvelopeV2(envelope, signedAt) {
      const canonicalData = canonicalJson(envelope.data);
      const digestSha256 = createHash("sha256").update(canonicalData, "utf8").digest("hex");
      if (envelope.schemaVersion !== 2 || envelope.payloadDigestSha256 !== digestSha256) {
        throw snapshotConfigError("SNAPSHOT_V2_ENVELOPE_INVALID", "snapshot v2 envelope digest or version is invalid");
      }
      const signatureInput = canonicalSnapshotV2SignatureInput(envelope);
      return {
        algorithm: "Ed25519",
        keyId,
        digestSha256,
        value: sign(null, Buffer.from(signatureInput, "utf8"), privateKey).toString("base64url"),
        signedAt,
      };
    },
  });
}

function normalizeCanonicalValue(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && (!Number.isSafeInteger(value) || !Number.isFinite(value))) {
      throw snapshotConfigError("SNAPSHOT_SIGNED_NUMBER_INVALID", "signed snapshot data permits safe integers only");
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(normalizeCanonicalValue);
  }
  return Object.fromEntries(
    Object.entries(value)
      .sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)
      .map(([key, child]) => [key, normalizeCanonicalValue(child)]),
  );
}

function readProtectedKeyFile(path, label) {
  const file = inspectKeyFile(path, label);
  if (process.platform !== "win32" && (file.status.mode & 0o077) !== 0) {
    throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_PERMISSIONS_INVALID", `${label} permissions must be owner-only`);
  }
  if (typeof process.getuid === "function" && file.status.uid !== process.getuid()) {
    throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_OWNER_INVALID", `${label} must be owned by the current service user`);
  }
  return readFileSync(file.realPath, "utf8");
}

function readPublicKeyFile(path, label) {
  const file = inspectKeyFile(path, label);
  return readFileSync(file.realPath, "utf8");
}

function inspectKeyFile(path, label) {
  if (!path || !isAbsolute(path)) {
    throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_PATH_INVALID", `${label} requires an absolute file path`);
  }
  const link = lstatSync(path);
  if (link.isSymbolicLink()) {
    throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_SYMLINK_FORBIDDEN", `${label} must not be a symbolic link`);
  }
  const realPath = realpathSync(path);
  const status = statSync(realPath);
  if (!status.isFile()) {
    throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_FILE_INVALID", `${label} must be a regular file`);
  }
  return { realPath, status };
}

function requiredIdentifier(value, label) {
  const normalized = optionalIdentifier(value, label);
  if (!normalized) {
    throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_ID_REQUIRED", `${label} is required`);
  }
  return normalized;
}

function optionalIdentifier(value, label) {
  if (!value) return null;
  const normalized = String(value).trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/.test(normalized)) {
    throw snapshotConfigError("SNAPSHOT_SIGNING_KEY_ID_INVALID", `${label} is invalid`);
  }
  return normalized;
}

function snapshotConfigError(code, message) {
  return Object.assign(new Error(message), { code });
}
