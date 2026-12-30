import {
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
} from 'node:crypto';
import { isIP } from 'node:net';
import { canonicalJson, sha256 } from '../audit/canonical.js';
import type { GatewayPolicyEnvelope, GatewayPolicyTuple } from '../types.js';
import {
  createSignedEnvelopeV2,
  type Ed25519VerificationKey,
  type MlDsa65Provider,
  type SignedEnvelopeV2,
  type VerifySignedEnvelopeV2Input,
  verifySignedEnvelopeV2,
} from './signed-envelope-v2.js';

export const GATEWAY_POLICY_SIGNATURE_CONTEXT = Buffer.from(
  'SecureTransmission Gateway Policy Snapshot v1\0',
  'utf8',
);

const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/u;
const MAXIMUM_POLICY_PAYLOAD_BYTES = 16 * 1024 * 1024;

function hasExactEnvelopeShape(value: GatewayPolicyEnvelope): boolean {
  return value !== null
    && typeof value === 'object'
    && !Array.isArray(value)
    && Object.keys(value).sort().join('|') === 'algorithm|format|keyId|payload|signature';
}

function decodeCanonicalBase64Url(value: unknown, expectedDecodedBytes?: number): Buffer | null {
  if (typeof value !== 'string' || value.length === 0 || !BASE64URL_PATTERN.test(value)) return null;
  const decoded = Buffer.from(value, 'base64url');
  if (
    decoded.length === 0
    || decoded.length > MAXIMUM_POLICY_PAYLOAD_BYTES
    || decoded.toString('base64url') !== value
    || (expectedDecodedBytes !== undefined && decoded.length !== expectedDecodedBytes)
  ) {
    return null;
  }
  return decoded;
}

function payloadIsCanonicalJson(payload: Buffer): boolean {
  try {
    const text = payload.toString('utf8');
    const parsed = JSON.parse(text) as unknown;
    return parsed !== null
      && typeof parsed === 'object'
      && !Array.isArray(parsed)
      && canonicalJson(parsed) === text;
  } catch {
    return false;
  }
}

function canonicalIp(value: string): string {
  const family = isIP(value);
  if (family === 4) {
    const normalized = value.split('.').map((part) => String(Number(part))).join('.');
    if (normalized !== value) throw new Error('Gateway policy contains a noncanonical IPv4 address');
    return value;
  }
  if (family === 6) {
    const normalized = new URL(`http://[${value}]/`).hostname.slice(1, -1);
    if (value !== value.toLowerCase() || normalized !== value) {
      throw new Error('Gateway policy contains a noncanonical IPv6 address');
    }
    return value;
  }
  throw new Error('Gateway policy contains an invalid IP address');
}

function tupleKey(tuple: GatewayPolicyTuple): string {
  return `${tuple.sourceIp}|${tuple.destinationIp}|${tuple.protocol}|${tuple.destinationPort}`;
}

export function normalizeGatewayPolicyTuples(values: readonly GatewayPolicyTuple[]): GatewayPolicyTuple[] {
  if (values.length > 100_000) throw new Error('Gateway policy exceeds 100000 tuples');
  const seen = new Set<string>();
  const result = values.map((tuple) => {
    const sourceIp = canonicalIp(tuple.sourceIp);
    const destinationIp = canonicalIp(tuple.destinationIp);
    if (isIP(sourceIp) !== isIP(destinationIp)) {
      throw new Error('Gateway policy tuple address families do not match');
    }
    if (tuple.protocol !== 'tcp' && tuple.protocol !== 'udp') {
      throw new Error('Gateway policy protocol is not supported');
    }
    if (!Number.isSafeInteger(tuple.destinationPort) || tuple.destinationPort < 1 || tuple.destinationPort > 65_535) {
      throw new Error('Gateway policy destination port is invalid');
    }
    const normalized = { sourceIp, destinationIp, protocol: tuple.protocol, destinationPort: tuple.destinationPort };
    const key = tupleKey(normalized);
    if (seen.has(key)) throw new Error('Gateway policy contains a duplicate tuple');
    seen.add(key);
    return normalized;
  });
  return result.sort((left, right) => {
    const leftKey = tupleKey(left);
    const rightKey = tupleKey(right);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
}

export function gatewayPolicyTupleDigest(tuples: readonly GatewayPolicyTuple[]): string {
  return sha256(canonicalJson(normalizeGatewayPolicyTuples(tuples)));
}

export function createGatewayPolicyEnvelope(input: {
  gatewayId: string;
  generation: number;
  policyEpoch: number;
  issuedAt: string;
  expiresAt: string;
  tuples: readonly GatewayPolicyTuple[];
  keyId: string;
  privateKeyPem: string;
}): { envelope: GatewayPolicyEnvelope; tuples: GatewayPolicyTuple[] } {
  if (!IDENTIFIER.test(input.gatewayId) || !IDENTIFIER.test(input.keyId)) {
    throw new Error('Gateway policy identifier is invalid');
  }
  if (!Number.isSafeInteger(input.generation) || input.generation < 1) {
    throw new Error('Gateway policy generation is invalid');
  }
  if (!Number.isSafeInteger(input.policyEpoch) || input.policyEpoch < 1) {
    throw new Error('Gateway policy epoch is invalid');
  }
  const issuedAt = new Date(input.issuedAt);
  const expiresAt = new Date(input.expiresAt);
  if (
    !Number.isFinite(issuedAt.getTime())
    || !Number.isFinite(expiresAt.getTime())
    || issuedAt.toISOString() !== input.issuedAt
    || expiresAt.toISOString() !== input.expiresAt
    || expiresAt <= issuedAt
    || expiresAt.getTime() - issuedAt.getTime() > 300_000
  ) {
    throw new Error('Gateway policy validity window is invalid');
  }
  const tuples = normalizeGatewayPolicyTuples(input.tuples);
  const payload = {
    expiresAt: input.expiresAt,
    gatewayId: input.gatewayId,
    generation: input.generation,
    issuedAt: input.issuedAt,
    policyEpoch: input.policyEpoch,
    schemaVersion: 1,
    tuples,
  };
  const payloadBytes = Buffer.from(canonicalJson(payload), 'utf8');
  const privateKey = createPrivateKey(input.privateKeyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('Gateway policy signing key must be Ed25519');
  const signature = sign(
    null,
    Buffer.concat([GATEWAY_POLICY_SIGNATURE_CONTEXT, payloadBytes]),
    privateKey,
  );
  return {
    envelope: {
      algorithm: 'Ed25519',
      format: 'secure-transmission.gateway-policy.v1',
      keyId: input.keyId,
      payload: payloadBytes.toString('base64url'),
      signature: signature.toString('base64url'),
    },
    tuples,
  };
}

export function createGatewayPolicyEnvelopeV2(input: {
  gatewayId: string;
  generation: number;
  previousGeneration?: number | null;
  policyEpoch: number;
  issuedAt: string;
  expiresAt: string;
  tuples: readonly GatewayPolicyTuple[];
  ed25519KeyId: string;
  ed25519PrivateKeyPem: string;
  mlDsa65KeyId: string;
  mlDsa65Provider: MlDsa65Provider;
}): { envelope: SignedEnvelopeV2; tuples: GatewayPolicyTuple[] } {
  const legacyValidated = createGatewayPolicyEnvelope({
    gatewayId: input.gatewayId,
    generation: input.generation,
    policyEpoch: input.policyEpoch,
    issuedAt: input.issuedAt,
    expiresAt: input.expiresAt,
    tuples: input.tuples,
    keyId: input.ed25519KeyId,
    privateKeyPem: input.ed25519PrivateKeyPem,
  });
  const legacyPayload = JSON.parse(Buffer.from(legacyValidated.envelope.payload, 'base64url').toString('utf8')) as Record<string, unknown>;
  const payload = {
    ...legacyPayload,
    schemaVersion: 2,
  };
  return {
    envelope: createSignedEnvelopeV2({
      context: 'policy',
      generation: input.generation,
      previousGeneration: input.previousGeneration ?? null,
      issuedAt: input.issuedAt,
      payload,
      ed25519: {
        keyId: input.ed25519KeyId,
        privateKeyPem: input.ed25519PrivateKeyPem,
      },
      mlDsa65: {
        keyId: input.mlDsa65KeyId,
        provider: input.mlDsa65Provider,
      },
    }),
    tuples: legacyValidated.tuples,
  };
}

export interface VerifiedGatewayPolicyEnvelopeV2 {
  envelope: SignedEnvelopeV2;
  gatewayId: string;
  generation: number;
  policyEpoch: number;
  issuedAt: string;
  expiresAt: string;
  tuples: GatewayPolicyTuple[];
  ed25519KeyId: string;
  mlDsa65KeyId: string;
  signingMaterialSha256: string;
}

export function verifyGatewayPolicyEnvelopeV2(input: {
  envelope: unknown;
  ed25519Keys: readonly Ed25519VerificationKey[];
  mlDsa65Provider: MlDsa65Provider;
  acceptedMlDsa65KeyIds: readonly string[];
  expectedGatewayId?: string;
  minimumPolicyEpoch?: number;
  minimumGenerationExclusive?: number;
  nowMs?: number;
}): VerifiedGatewayPolicyEnvelopeV2 | null {
  try {
    const verificationInput: VerifySignedEnvelopeV2Input = {
      expectedContext: 'policy',
      ed25519Keys: input.ed25519Keys,
      mlDsa65Provider: input.mlDsa65Provider,
      acceptedMlDsa65KeyIds: input.acceptedMlDsa65KeyIds,
    };
    if (input.minimumGenerationExclusive !== undefined) {
      verificationInput.minimumGenerationExclusive = input.minimumGenerationExclusive;
    }
    const verified = verifySignedEnvelopeV2(input.envelope, verificationInput);
    const payload = verified.envelope.payload;
    if (payload.schemaVersion !== 2) return null;
    if (typeof payload.gatewayId !== 'string' || !IDENTIFIER.test(payload.gatewayId)) return null;
    if (input.expectedGatewayId !== undefined && payload.gatewayId !== input.expectedGatewayId) return null;
    if (typeof payload.generation !== 'number' || !Number.isSafeInteger(payload.generation) || payload.generation !== verified.envelope.generation) return null;
    const policyEpoch = payload.policyEpoch;
    if (typeof policyEpoch !== 'number' || !Number.isSafeInteger(policyEpoch) || policyEpoch < (input.minimumPolicyEpoch ?? 1)) return null;
    if (typeof payload.issuedAt !== 'string' || typeof payload.expiresAt !== 'string') return null;
    const issuedAt = new Date(payload.issuedAt);
    const expiresAt = new Date(payload.expiresAt);
    if (
      !Number.isFinite(issuedAt.getTime())
      || !Number.isFinite(expiresAt.getTime())
      || issuedAt.toISOString() !== payload.issuedAt
      || expiresAt.toISOString() !== payload.expiresAt
      || expiresAt <= issuedAt
      || expiresAt.getTime() - issuedAt.getTime() > 300_000
      || (input.nowMs !== undefined && (input.nowMs < issuedAt.getTime() || input.nowMs >= expiresAt.getTime()))
    ) {
      return null;
    }
    if (!Array.isArray(payload.tuples)) return null;
    const tuples = normalizeGatewayPolicyTuples(payload.tuples as unknown as GatewayPolicyTuple[]);
    if (canonicalJson(payload.tuples) !== canonicalJson(tuples)) return null;
    return {
      envelope: verified.envelope,
      gatewayId: payload.gatewayId,
      generation: verified.envelope.generation,
      policyEpoch,
      issuedAt: payload.issuedAt,
      expiresAt: payload.expiresAt,
      tuples,
      ed25519KeyId: verified.ed25519KeyId,
      mlDsa65KeyId: verified.mlDsa65KeyId,
      signingMaterialSha256: verified.signingMaterialSha256,
    };
  } catch {
    return null;
  }
}

export function verifyGatewayPolicyEnvelopeSignature(
  envelope: GatewayPolicyEnvelope,
  publicKeyPem: string,
): boolean {
  try {
    if (
      !hasExactEnvelopeShape(envelope)
      || envelope.algorithm !== 'Ed25519'
      || envelope.format !== 'secure-transmission.gateway-policy.v1'
      || !IDENTIFIER.test(envelope.keyId)
    ) {
      return false;
    }
    const publicKey = createPublicKey(publicKeyPem);
    if (publicKey.asymmetricKeyType !== 'ed25519') return false;
    const payload = decodeCanonicalBase64Url(envelope.payload);
    const signature = decodeCanonicalBase64Url(envelope.signature, 64);
    return payload !== null
      && signature !== null
      && payloadIsCanonicalJson(payload)
      && verify(
        null,
        Buffer.concat([GATEWAY_POLICY_SIGNATURE_CONTEXT, payload]),
        publicKey,
        signature,
      );
  } catch {
    return false;
  }
}
