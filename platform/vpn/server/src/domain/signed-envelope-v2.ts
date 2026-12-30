import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as signEd25519,
  verify as verifyEd25519,
} from 'node:crypto';
import { canonicalJson, sha256 } from '../audit/canonical.js';
import type { JsonObject, JsonValue } from '../types.js';

export const SIGNED_ENVELOPE_V2_FORMAT = 'secure-transmission.signed-envelope.v2';
export const SIGNED_ENVELOPE_V2_SCHEMA_VERSION = 2;

export const SIGNED_ENVELOPE_V2_CONTEXTS = [
  'policy',
  'tunnel_assertion',
  'firewall_ack',
  'release',
  'backup_attestation',
] as const;

export type SignedEnvelopeV2Context = typeof SIGNED_ENVELOPE_V2_CONTEXTS[number];
export type SignedEnvelopeV2Algorithm = 'Ed25519' | 'ML-DSA-65';
export type SignedEnvelopeAcceptanceMode = 'migration' | 'ga';

export interface SignedEnvelopeV2Signature {
  algorithm: SignedEnvelopeV2Algorithm;
  keyId: string;
  signature: string;
}

export interface SignedEnvelopeV2<TPayload extends JsonObject = JsonObject> {
  format: typeof SIGNED_ENVELOPE_V2_FORMAT;
  schemaVersion: typeof SIGNED_ENVELOPE_V2_SCHEMA_VERSION;
  context: SignedEnvelopeV2Context;
  generation: number;
  previousGeneration: number | null;
  issuedAt: string;
  payloadDigestSha256: string;
  payload: TPayload;
  signatures: SignedEnvelopeV2Signature[];
}

export interface Ed25519SigningKey {
  keyId: string;
  privateKeyPem: string;
}

export interface Ed25519VerificationKey {
  keyId: string;
  publicKeyPem: string;
}

export interface MlDsa65SignInput {
  context: SignedEnvelopeV2Context;
  keyId: string;
  signingMaterial: Buffer;
  payloadDigestSha256: string;
  generation: number;
}

export interface MlDsa65VerifyInput extends MlDsa65SignInput {
  signature: string;
}

export interface MlDsa65Provider {
  sign(input: MlDsa65SignInput): string;
  verify(input: MlDsa65VerifyInput): boolean;
}

export interface CreateSignedEnvelopeV2Input<TPayload extends JsonObject = JsonObject> {
  context: SignedEnvelopeV2Context;
  generation: number;
  previousGeneration?: number | null;
  issuedAt: string;
  payload: TPayload;
  ed25519: Ed25519SigningKey;
  mlDsa65: {
    keyId: string;
    provider: MlDsa65Provider;
  };
}

export interface VerifySignedEnvelopeV2Input {
  expectedContext: SignedEnvelopeV2Context;
  ed25519Keys: readonly Ed25519VerificationKey[];
  mlDsa65Provider: MlDsa65Provider;
  acceptedMlDsa65KeyIds: readonly string[];
  minimumGenerationExclusive?: number;
}

export interface VerifiedSignedEnvelopeV2<TPayload extends JsonObject = JsonObject> {
  envelope: SignedEnvelopeV2<TPayload>;
  ed25519KeyId: string;
  mlDsa65KeyId: string;
  signingMaterialSha256: string;
}

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/u;
const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/u;
const MAXIMUM_ENVELOPE_PAYLOAD_BYTES = 16 * 1024 * 1024;
const MAXIMUM_SIGNATURE_BYTES = 64 * 1024;

const V1_MIGRATION_FORMATS = new Set([
  'secure-transmission.gateway-policy.v1',
  'secure-transmission.application-bundle.v1',
]);

interface SignedEnvelopeV2Body<TPayload extends JsonObject = JsonObject> {
  format: typeof SIGNED_ENVELOPE_V2_FORMAT;
  schemaVersion: typeof SIGNED_ENVELOPE_V2_SCHEMA_VERSION;
  context: SignedEnvelopeV2Context;
  generation: number;
  previousGeneration: number | null;
  issuedAt: string;
  payloadDigestSha256: string;
  payload: TPayload;
}

export function createSignedEnvelopeV2<TPayload extends JsonObject>(
  input: CreateSignedEnvelopeV2Input<TPayload>,
): SignedEnvelopeV2<TPayload> {
  validateContext(input.context);
  validateGeneration(input.generation, 'SignedEnvelopeV2 generation');
  const previousGeneration = input.previousGeneration ?? null;
  if (previousGeneration !== null) {
    validateGeneration(previousGeneration, 'SignedEnvelopeV2 previous generation');
    if (previousGeneration >= input.generation) {
      throw new Error('SignedEnvelopeV2 previous generation must be lower than generation');
    }
  }
  validateIsoInstant(input.issuedAt, 'SignedEnvelopeV2 issuedAt');
  validateIdentifier(input.ed25519.keyId, 'SignedEnvelopeV2 Ed25519 key ID');
  validateIdentifier(input.mlDsa65.keyId, 'SignedEnvelopeV2 ML-DSA-65 key ID');
  assertJsonObject(input.payload, 'SignedEnvelopeV2 payload');

  const payloadDigestSha256 = sha256(canonicalJson(input.payload));
  const body: SignedEnvelopeV2Body<TPayload> = {
    format: SIGNED_ENVELOPE_V2_FORMAT,
    schemaVersion: SIGNED_ENVELOPE_V2_SCHEMA_VERSION,
    context: input.context,
    generation: input.generation,
    previousGeneration,
    issuedAt: input.issuedAt,
    payloadDigestSha256,
    payload: input.payload,
  };
  assertMaximumPayloadSize(body);
  const signingMaterial = signedEnvelopeV2SigningMaterial(body);
  const ed25519Key = createPrivateKey(input.ed25519.privateKeyPem);
  if (ed25519Key.asymmetricKeyType !== 'ed25519') {
    throw new Error('SignedEnvelopeV2 Ed25519 signing key must be Ed25519');
  }
  const ed25519Signature = signEd25519(null, signingMaterial, ed25519Key).toString('base64url');
  const mlDsa65Signature = input.mlDsa65.provider.sign({
    context: input.context,
    keyId: input.mlDsa65.keyId,
    signingMaterial,
    payloadDigestSha256,
    generation: input.generation,
  });
  validateCanonicalBase64Url(mlDsa65Signature, 'SignedEnvelopeV2 ML-DSA-65 signature');

  return {
    ...body,
    signatures: [
      { algorithm: 'Ed25519', keyId: input.ed25519.keyId, signature: ed25519Signature },
      { algorithm: 'ML-DSA-65', keyId: input.mlDsa65.keyId, signature: mlDsa65Signature },
    ],
  };
}

export function verifySignedEnvelopeV2<TPayload extends JsonObject = JsonObject>(
  value: unknown,
  input: VerifySignedEnvelopeV2Input,
): VerifiedSignedEnvelopeV2<TPayload> {
  const envelope = parseSignedEnvelopeV2<TPayload>(value);
  if (envelope.context !== input.expectedContext) {
    throw new Error('SignedEnvelopeV2 context mismatch');
  }
  assertSignedEnvelopeV2GenerationAccepted(envelope, input.minimumGenerationExclusive ?? 0);

  const body = signedEnvelopeV2Body(envelope);
  const signingMaterial = signedEnvelopeV2SigningMaterial(body);
  const ed25519Signature = signatureFor(envelope, 'Ed25519');
  const mlDsa65Signature = signatureFor(envelope, 'ML-DSA-65');
  if (!verifyEd25519Signature(ed25519Signature, signingMaterial, input.ed25519Keys)) {
    throw new Error('SignedEnvelopeV2 Ed25519 signature verification failed');
  }
  if (!input.acceptedMlDsa65KeyIds.includes(mlDsa65Signature.keyId)) {
    throw new Error('SignedEnvelopeV2 ML-DSA-65 key ID is not accepted');
  }
  if (!input.mlDsa65Provider.verify({
    context: envelope.context,
    keyId: mlDsa65Signature.keyId,
    signingMaterial,
    payloadDigestSha256: envelope.payloadDigestSha256,
    generation: envelope.generation,
    signature: mlDsa65Signature.signature,
  })) {
    throw new Error('SignedEnvelopeV2 ML-DSA-65 signature verification failed');
  }
  return {
    envelope,
    ed25519KeyId: ed25519Signature.keyId,
    mlDsa65KeyId: mlDsa65Signature.keyId,
    signingMaterialSha256: createHash('sha256').update(signingMaterial).digest('hex'),
  };
}

export function parseSignedEnvelopeV2<TPayload extends JsonObject = JsonObject>(
  value: unknown,
): SignedEnvelopeV2<TPayload> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('SignedEnvelopeV2 must be an object');
  }
  assertExactKeys(value, [
    'context',
    'format',
    'generation',
    'issuedAt',
    'payload',
    'payloadDigestSha256',
    'previousGeneration',
    'schemaVersion',
    'signatures',
  ], 'SignedEnvelopeV2');
  const envelope = value as Record<string, unknown>;
  if (envelope.format !== SIGNED_ENVELOPE_V2_FORMAT || envelope.schemaVersion !== SIGNED_ENVELOPE_V2_SCHEMA_VERSION) {
    throw new Error('SignedEnvelopeV2 format or schema version is invalid');
  }
  validateContext(envelope.context);
  validateGeneration(envelope.generation, 'SignedEnvelopeV2 generation');
  if (envelope.previousGeneration !== null) {
    validateGeneration(envelope.previousGeneration, 'SignedEnvelopeV2 previous generation');
    if (envelope.previousGeneration >= envelope.generation) {
      throw new Error('SignedEnvelopeV2 previous generation must be lower than generation');
    }
  }
  validateIsoInstant(envelope.issuedAt, 'SignedEnvelopeV2 issuedAt');
  if (typeof envelope.payloadDigestSha256 !== 'string' || !SHA256_HEX_PATTERN.test(envelope.payloadDigestSha256)) {
    throw new Error('SignedEnvelopeV2 payload digest is invalid');
  }
  assertJsonObject(envelope.payload, 'SignedEnvelopeV2 payload');
  if (sha256(canonicalJson(envelope.payload)) !== envelope.payloadDigestSha256) {
    throw new Error('SignedEnvelopeV2 payload digest mismatch');
  }
  if (!Array.isArray(envelope.signatures) || envelope.signatures.length !== 2) {
    throw new Error('SignedEnvelopeV2 must carry exactly two signatures');
  }
  const parsedSignatures = envelope.signatures.map((signature) => parseSignature(signature));
  if (parsedSignatures.filter((signature) => signature.algorithm === 'Ed25519').length !== 1
    || parsedSignatures.filter((signature) => signature.algorithm === 'ML-DSA-65').length !== 1) {
    throw new Error('SignedEnvelopeV2 must carry one Ed25519 and one ML-DSA-65 signature');
  }
  assertMaximumPayloadSize(signedEnvelopeV2Body({
    ...envelope,
    context: envelope.context,
    generation: envelope.generation,
    previousGeneration: envelope.previousGeneration,
    issuedAt: envelope.issuedAt,
    payloadDigestSha256: envelope.payloadDigestSha256,
    payload: envelope.payload,
    signatures: parsedSignatures,
  } as SignedEnvelopeV2<TPayload>));
  return {
    format: SIGNED_ENVELOPE_V2_FORMAT,
    schemaVersion: SIGNED_ENVELOPE_V2_SCHEMA_VERSION,
    context: envelope.context,
    generation: envelope.generation,
    previousGeneration: envelope.previousGeneration,
    issuedAt: envelope.issuedAt,
    payloadDigestSha256: envelope.payloadDigestSha256,
    payload: envelope.payload,
    signatures: parsedSignatures,
  } as SignedEnvelopeV2<TPayload>;
}

export function detectSignedEnvelopeVersion(value: unknown): 'v1' | 'v2' | 'unknown' {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return 'unknown';
  const record = value as Record<string, unknown>;
  if (record.format === SIGNED_ENVELOPE_V2_FORMAT && record.schemaVersion === SIGNED_ENVELOPE_V2_SCHEMA_VERSION) {
    return 'v2';
  }
  if (typeof record.format === 'string' && V1_MIGRATION_FORMATS.has(record.format)) return 'v1';
  if (record.algorithm === 'Ed25519' && typeof record.signature === 'string' && typeof record.payload === 'string') return 'v1';
  if (record.signature_algorithm === 'Ed25519' && typeof record.signature === 'string' && record.content) return 'v1';
  return 'unknown';
}

export function assertFabricEnvelopeAllowedForMode(value: unknown, mode: SignedEnvelopeAcceptanceMode): void {
  const version = detectSignedEnvelopeVersion(value);
  if (mode === 'ga') {
    if (version !== 'v2') throw new Error('Production GA requires SignedEnvelopeV2');
    return;
  }
  if (version !== 'v1' && version !== 'v2') {
    throw new Error('Migration mode accepts only recognized signed envelope versions');
  }
}

export function assertSignedEnvelopeV2GenerationAccepted(
  envelope: Pick<SignedEnvelopeV2, 'generation'>,
  minimumGenerationExclusive: number,
): void {
  validateGeneration(envelope.generation, 'SignedEnvelopeV2 generation');
  if (!Number.isSafeInteger(minimumGenerationExclusive) || minimumGenerationExclusive < 0) {
    throw new Error('SignedEnvelopeV2 generation high-water is invalid');
  }
  if (envelope.generation <= minimumGenerationExclusive) {
    throw new Error('SignedEnvelopeV2 generation does not advance the high-water mark');
  }
}

function signedEnvelopeV2Body<TPayload extends JsonObject>(
  envelope: SignedEnvelopeV2<TPayload>,
): SignedEnvelopeV2Body<TPayload> {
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

function signedEnvelopeV2SigningMaterial(body: SignedEnvelopeV2Body): Buffer {
  return Buffer.concat([
    Buffer.from(`SecureTransmission SignedEnvelopeV2 ${body.context}\0`, 'utf8'),
    Buffer.from(canonicalJson(body), 'utf8'),
  ]);
}

function verifyEd25519Signature(
  signature: SignedEnvelopeV2Signature,
  signingMaterial: Buffer,
  keys: readonly Ed25519VerificationKey[],
): boolean {
  const matches = keys.filter((key) => key.keyId === signature.keyId);
  if (matches.length !== 1) return false;
  validateIdentifier(signature.keyId, 'SignedEnvelopeV2 Ed25519 key ID');
  const publicKey = createPublicKey(matches[0]!.publicKeyPem);
  if (publicKey.asymmetricKeyType !== 'ed25519') return false;
  const signatureBytes = validateCanonicalBase64Url(signature.signature, 'SignedEnvelopeV2 Ed25519 signature', 64);
  return verifyEd25519(null, signingMaterial, publicKey, signatureBytes);
}

function signatureFor(envelope: SignedEnvelopeV2, algorithm: SignedEnvelopeV2Algorithm): SignedEnvelopeV2Signature {
  const matches = envelope.signatures.filter((signature) => signature.algorithm === algorithm);
  if (matches.length !== 1) throw new Error(`SignedEnvelopeV2 ${algorithm} signature is missing or duplicated`);
  return matches[0]!;
}

function parseSignature(value: unknown): SignedEnvelopeV2Signature {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('SignedEnvelopeV2 signature must be an object');
  }
  assertExactKeys(value, ['algorithm', 'keyId', 'signature'], 'SignedEnvelopeV2 signature');
  const signature = value as Record<string, unknown>;
  if (signature.algorithm !== 'Ed25519' && signature.algorithm !== 'ML-DSA-65') {
    throw new Error('SignedEnvelopeV2 signature algorithm is invalid');
  }
  validateIdentifier(signature.keyId, 'SignedEnvelopeV2 signature key ID');
  if (typeof signature.signature !== 'string') {
    throw new Error('SignedEnvelopeV2 signature is invalid');
  }
  validateCanonicalBase64Url(signature.signature, 'SignedEnvelopeV2 signature');
  return {
    algorithm: signature.algorithm,
    keyId: signature.keyId,
    signature: signature.signature,
  };
}

function validateContext(value: unknown): asserts value is SignedEnvelopeV2Context {
  if (!SIGNED_ENVELOPE_V2_CONTEXTS.includes(value as SignedEnvelopeV2Context)) {
    throw new Error('SignedEnvelopeV2 context is invalid');
  }
}

function validateGeneration(value: unknown, label: string): asserts value is number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1) {
    throw new Error(`${label} is invalid`);
  }
}

function validateIsoInstant(value: unknown, label: string): asserts value is string {
  if (typeof value !== 'string') throw new Error(`${label} is invalid`);
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) {
    throw new Error(`${label} is invalid`);
  }
}

function validateIdentifier(value: unknown, label: string): asserts value is string {
  if (typeof value !== 'string' || !IDENTIFIER_PATTERN.test(value)) {
    throw new Error(`${label} is invalid`);
  }
}

function validateCanonicalBase64Url(value: unknown, label: string, expectedBytes?: number): Buffer {
  if (typeof value !== 'string' || value.length === 0 || !BASE64URL_PATTERN.test(value)) {
    throw new Error(`${label} is invalid`);
  }
  const bytes = Buffer.from(value, 'base64url');
  if (
    bytes.length === 0
    || bytes.length > MAXIMUM_SIGNATURE_BYTES
    || bytes.toString('base64url') !== value
    || (expectedBytes !== undefined && bytes.length !== expectedBytes)
  ) {
    throw new Error(`${label} is invalid`);
  }
  return bytes;
}

function assertJsonObject(value: unknown, label: string): asserts value is JsonObject {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be a JSON object`);
  }
  assertJsonValue(value, label, 0);
}

function assertJsonValue(value: unknown, label: string, depth: number): asserts value is JsonValue {
  if (depth > 64) throw new Error(`${label} is too deeply nested`);
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error(`${label} contains a non-finite number`);
    return;
  }
  if (Array.isArray(value)) {
    if (value.length > 100_000) throw new Error(`${label} contains too many array items`);
    for (const child of value) assertJsonValue(child, label, depth + 1);
    return;
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length > 10_000) throw new Error(`${label} contains too many object members`);
    for (const [key, child] of entries) {
      if (key === '' || key === '__proto__' || key === 'prototype' || key === 'constructor') {
        throw new Error(`${label} contains an unsafe object member`);
      }
      assertJsonValue(child, label, depth + 1);
    }
    return;
  }
  throw new Error(`${label} contains a non-JSON value`);
}

function assertMaximumPayloadSize(body: SignedEnvelopeV2Body): void {
  if (Buffer.byteLength(canonicalJson(body), 'utf8') > MAXIMUM_ENVELOPE_PAYLOAD_BYTES) {
    throw new Error('SignedEnvelopeV2 payload is too large');
  }
}

function assertExactKeys(value: object, keys: readonly string[], label: string): void {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new Error(`${label} contains unexpected members`);
  }
}
