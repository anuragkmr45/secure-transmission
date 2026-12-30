import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as signEd25519,
  verify as verifyEd25519,
} from "node:crypto";

export const SIGNED_ENVELOPE_V2_FORMAT = "secure-transmission.signed-envelope.v2";
export const SIGNED_ENVELOPE_V2_SCHEMA_VERSION = 2;
export const SIGNED_ENVELOPE_V2_CONTEXTS = Object.freeze([
  "policy",
  "tunnel_assertion",
  "firewall_ack",
  "release",
  "backup_attestation",
]);

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/u;
const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/u;
const MAXIMUM_ENVELOPE_PAYLOAD_BYTES = 16 * 1024 * 1024;
const MAXIMUM_SIGNATURE_BYTES = 64 * 1024;

export function canonicalJson(value) {
  assertJsonValue(value, "SignedEnvelopeV2 JSON value", 0);
  return canonicalJsonUnchecked(value);
}

export function createSignedEnvelopeV2({
  context,
  generation,
  previousGeneration = null,
  issuedAt,
  payload,
  ed25519,
  mlDsa65,
}) {
  validateContext(context);
  validateGeneration(generation, "SignedEnvelopeV2 generation");
  if (previousGeneration !== null) {
    validateGeneration(previousGeneration, "SignedEnvelopeV2 previous generation");
    if (previousGeneration >= generation) {
      throw new Error("SignedEnvelopeV2 previous generation must be lower than generation");
    }
  }
  validateIsoInstant(issuedAt, "SignedEnvelopeV2 issuedAt");
  validateIdentifier(ed25519?.keyId, "SignedEnvelopeV2 Ed25519 key ID");
  validateIdentifier(mlDsa65?.keyId, "SignedEnvelopeV2 ML-DSA-65 key ID");
  if (typeof mlDsa65?.provider?.sign !== "function") {
    throw new Error("SignedEnvelopeV2 ML-DSA-65 signing provider is required");
  }
  assertJsonObject(payload, "SignedEnvelopeV2 payload");

  const payloadDigestSha256 = sha256Hex(canonicalJson(payload));
  const body = {
    format: SIGNED_ENVELOPE_V2_FORMAT,
    schemaVersion: SIGNED_ENVELOPE_V2_SCHEMA_VERSION,
    context,
    generation,
    previousGeneration,
    issuedAt,
    payloadDigestSha256,
    payload,
  };
  assertMaximumPayloadSize(body);
  const signingMaterial = signingMaterialFor(body);
  const privateKey = createPrivateKey(ed25519.privateKeyPem);
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error("SignedEnvelopeV2 Ed25519 signing key must be Ed25519");
  }
  const ed25519Signature = signEd25519(null, signingMaterial, privateKey).toString("base64url");
  const mlDsa65Signature = mlDsa65.provider.sign({
    context,
    keyId: mlDsa65.keyId,
    signingMaterial,
    payloadDigestSha256,
    generation,
  });
  validateCanonicalBase64Url(mlDsa65Signature, "SignedEnvelopeV2 ML-DSA-65 signature");

  return {
    ...body,
    signatures: [
      { algorithm: "Ed25519", keyId: ed25519.keyId, signature: ed25519Signature },
      { algorithm: "ML-DSA-65", keyId: mlDsa65.keyId, signature: mlDsa65Signature },
    ],
  };
}

export function verifySignedEnvelopeV2(value, {
  expectedContext,
  ed25519Keys,
  mlDsa65Provider,
  acceptedMlDsa65KeyIds,
  minimumGenerationExclusive = 0,
}) {
  const envelope = parseSignedEnvelopeV2(value);
  if (envelope.context !== expectedContext) {
    throw new Error("SignedEnvelopeV2 context mismatch");
  }
  validateGenerationHighWater(envelope.generation, minimumGenerationExclusive);
  if (typeof mlDsa65Provider?.verify !== "function") {
    throw new Error("SignedEnvelopeV2 ML-DSA-65 verification provider is required");
  }
  if (!Array.isArray(acceptedMlDsa65KeyIds) || acceptedMlDsa65KeyIds.length === 0) {
    throw new Error("SignedEnvelopeV2 accepted ML-DSA-65 key IDs are required");
  }
  for (const keyId of acceptedMlDsa65KeyIds) {
    validateIdentifier(keyId, "SignedEnvelopeV2 accepted ML-DSA-65 key ID");
  }

  const body = bodyFor(envelope);
  const signingMaterial = signingMaterialFor(body);
  const ed25519Signature = signatureFor(envelope, "Ed25519");
  const mlDsa65Signature = signatureFor(envelope, "ML-DSA-65");
  if (!verifyEd25519Signature(ed25519Signature, signingMaterial, ed25519Keys)) {
    throw new Error("SignedEnvelopeV2 Ed25519 signature verification failed");
  }
  if (!acceptedMlDsa65KeyIds.includes(mlDsa65Signature.keyId)) {
    throw new Error("SignedEnvelopeV2 ML-DSA-65 key ID is not accepted");
  }
  if (!mlDsa65Provider.verify({
    context: envelope.context,
    keyId: mlDsa65Signature.keyId,
    signingMaterial,
    payloadDigestSha256: envelope.payloadDigestSha256,
    generation: envelope.generation,
    signature: mlDsa65Signature.signature,
  })) {
    throw new Error("SignedEnvelopeV2 ML-DSA-65 signature verification failed");
  }
  return Object.freeze({
    envelope,
    ed25519KeyId: ed25519Signature.keyId,
    mlDsa65KeyId: mlDsa65Signature.keyId,
    signingMaterialSha256: createHash("sha256").update(signingMaterial).digest("hex"),
  });
}

export function isSignedEnvelopeV2(value) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    value.format === SIGNED_ENVELOPE_V2_FORMAT &&
    value.schemaVersion === SIGNED_ENVELOPE_V2_SCHEMA_VERSION
  );
}

export function parseSignedEnvelopeV2(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("SignedEnvelopeV2 must be an object");
  }
  assertExactKeys(value, [
    "context",
    "format",
    "generation",
    "issuedAt",
    "payload",
    "payloadDigestSha256",
    "previousGeneration",
    "schemaVersion",
    "signatures",
  ], "SignedEnvelopeV2");
  if (value.format !== SIGNED_ENVELOPE_V2_FORMAT || value.schemaVersion !== SIGNED_ENVELOPE_V2_SCHEMA_VERSION) {
    throw new Error("SignedEnvelopeV2 format or schema version is invalid");
  }
  validateContext(value.context);
  validateGeneration(value.generation, "SignedEnvelopeV2 generation");
  if (value.previousGeneration !== null) {
    validateGeneration(value.previousGeneration, "SignedEnvelopeV2 previous generation");
    if (value.previousGeneration >= value.generation) {
      throw new Error("SignedEnvelopeV2 previous generation must be lower than generation");
    }
  }
  validateIsoInstant(value.issuedAt, "SignedEnvelopeV2 issuedAt");
  if (typeof value.payloadDigestSha256 !== "string" || !SHA256_HEX_PATTERN.test(value.payloadDigestSha256)) {
    throw new Error("SignedEnvelopeV2 payload digest is invalid");
  }
  assertJsonObject(value.payload, "SignedEnvelopeV2 payload");
  if (sha256Hex(canonicalJson(value.payload)) !== value.payloadDigestSha256) {
    throw new Error("SignedEnvelopeV2 payload digest mismatch");
  }
  if (!Array.isArray(value.signatures) || value.signatures.length !== 2) {
    throw new Error("SignedEnvelopeV2 must carry exactly two signatures");
  }
  const signatures = value.signatures.map(parseSignature);
  if (
    signatures.filter((signature) => signature.algorithm === "Ed25519").length !== 1 ||
    signatures.filter((signature) => signature.algorithm === "ML-DSA-65").length !== 1
  ) {
    throw new Error("SignedEnvelopeV2 must carry one Ed25519 and one ML-DSA-65 signature");
  }
  const parsed = {
    format: SIGNED_ENVELOPE_V2_FORMAT,
    schemaVersion: SIGNED_ENVELOPE_V2_SCHEMA_VERSION,
    context: value.context,
    generation: value.generation,
    previousGeneration: value.previousGeneration,
    issuedAt: value.issuedAt,
    payloadDigestSha256: value.payloadDigestSha256,
    payload: value.payload,
    signatures,
  };
  assertMaximumPayloadSize(bodyFor(parsed));
  return parsed;
}

function verifyEd25519Signature(signature, signingMaterial, keys) {
  if (!Array.isArray(keys) || keys.length === 0) return false;
  const matches = keys.filter((key) => key.keyId === signature.keyId);
  if (matches.length !== 1) return false;
  const key = matches[0];
  validateIdentifier(key.keyId, "SignedEnvelopeV2 Ed25519 key ID");
  const publicKey = key.publicKey ?? createPublicKey(key.publicKeyPem);
  if (publicKey.asymmetricKeyType !== "ed25519") return false;
  const signatureBytes = validateCanonicalBase64Url(signature.signature, "SignedEnvelopeV2 Ed25519 signature", 64);
  return verifyEd25519(null, signingMaterial, publicKey, signatureBytes);
}

function parseSignature(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("SignedEnvelopeV2 signature must be an object");
  }
  assertExactKeys(value, ["algorithm", "keyId", "signature"], "SignedEnvelopeV2 signature");
  if (value.algorithm !== "Ed25519" && value.algorithm !== "ML-DSA-65") {
    throw new Error("SignedEnvelopeV2 signature algorithm is invalid");
  }
  validateIdentifier(value.keyId, "SignedEnvelopeV2 signature key ID");
  validateCanonicalBase64Url(value.signature, "SignedEnvelopeV2 signature");
  return {
    algorithm: value.algorithm,
    keyId: value.keyId,
    signature: value.signature,
  };
}

function signatureFor(envelope, algorithm) {
  const matches = envelope.signatures.filter((signature) => signature.algorithm === algorithm);
  if (matches.length !== 1) {
    throw new Error(`SignedEnvelopeV2 ${algorithm} signature is missing or duplicated`);
  }
  return matches[0];
}

function bodyFor(envelope) {
  return {
    format: envelope.format,
    schemaVersion: envelope.schemaVersion,
    context: envelope.context,
    generation: envelope.generation,
    previousGeneration: envelope.previousGeneration,
    issuedAt: envelope.issuedAt,
    payloadDigestSha256: envelope.payloadDigestSha256,
    payload: envelope.payload,
  };
}

function signingMaterialFor(body) {
  return Buffer.concat([
    Buffer.from(`SecureTransmission SignedEnvelopeV2 ${body.context}\0`, "utf8"),
    Buffer.from(canonicalJson(body), "utf8"),
  ]);
}

function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}

function validateContext(value) {
  if (!SIGNED_ENVELOPE_V2_CONTEXTS.includes(value)) {
    throw new Error("SignedEnvelopeV2 context is invalid");
  }
}

function validateGeneration(value, label) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error(`${label} is invalid`);
  }
}

function validateGenerationHighWater(generation, minimumGenerationExclusive) {
  validateGeneration(generation, "SignedEnvelopeV2 generation");
  if (!Number.isSafeInteger(minimumGenerationExclusive) || minimumGenerationExclusive < 0) {
    throw new Error("SignedEnvelopeV2 generation high-water is invalid");
  }
  if (generation <= minimumGenerationExclusive) {
    throw new Error("SignedEnvelopeV2 generation does not advance the high-water mark");
  }
}

function validateIsoInstant(value, label) {
  if (typeof value !== "string") throw new Error(`${label} is invalid`);
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) {
    throw new Error(`${label} is invalid`);
  }
}

function validateIdentifier(value, label) {
  if (typeof value !== "string" || !IDENTIFIER_PATTERN.test(value)) {
    throw new Error(`${label} is invalid`);
  }
}

function validateCanonicalBase64Url(value, label, expectedBytes = undefined) {
  if (typeof value !== "string" || value.length === 0 || !BASE64URL_PATTERN.test(value)) {
    throw new Error(`${label} is invalid`);
  }
  const bytes = Buffer.from(value, "base64url");
  if (
    bytes.length === 0 ||
    bytes.length > MAXIMUM_SIGNATURE_BYTES ||
    bytes.toString("base64url") !== value ||
    (expectedBytes !== undefined && bytes.length !== expectedBytes)
  ) {
    throw new Error(`${label} is invalid`);
  }
  return bytes;
}

function assertJsonObject(value, label) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${label} must be a JSON object`);
  }
  assertJsonValue(value, label, 0);
}

function assertJsonValue(value, label, depth) {
  if (depth > 64) throw new Error(`${label} is too deeply nested`);
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error(`${label} contains a non-finite number`);
    return;
  }
  if (Array.isArray(value)) {
    if (value.length > 100_000) throw new Error(`${label} contains too many array items`);
    for (const child of value) assertJsonValue(child, label, depth + 1);
    return;
  }
  if (typeof value === "object") {
    if (Object.getPrototypeOf(value) !== Object.prototype) {
      throw new Error(`${label} must contain plain JSON objects only`);
    }
    const entries = Object.entries(value);
    if (entries.length > 10_000) throw new Error(`${label} contains too many object members`);
    for (const [key, child] of entries) {
      if (key === "" || key === "__proto__" || key === "prototype" || key === "constructor") {
        throw new Error(`${label} contains an unsafe object member`);
      }
      assertJsonValue(child, label, depth + 1);
    }
    return;
  }
  throw new Error(`${label} contains a non-JSON value`);
}

function canonicalJsonUnchecked(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") return String(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJsonUnchecked).join(",")}]`;
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJsonUnchecked(value[key])}`)
    .join(",")}}`;
}

function assertMaximumPayloadSize(body) {
  if (Buffer.byteLength(canonicalJson(body), "utf8") > MAXIMUM_ENVELOPE_PAYLOAD_BYTES) {
    throw new Error("SignedEnvelopeV2 payload is too large");
  }
}

function assertExactKeys(value, keys, label) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new Error(`${label} contains unexpected members`);
  }
}
