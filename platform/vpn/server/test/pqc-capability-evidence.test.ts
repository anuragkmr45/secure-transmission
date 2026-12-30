import { generateKeyPairSync, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '../src/audit/canonical.js';
import {
  isFreshVerifiedPqcEvidence,
  pqcEvidencePublicSummary,
  validateVerifiedPqcEvidence,
} from '../src/domain/pqc-capability-evidence.js';
import { verifyIndependentPqcEvidenceEnvelope } from '../src/domain/pqc-evidence-envelope.js';
import type { JsonObject, PqcCapabilityEvidence } from '../src/types.js';

const now = new Date('2026-08-03T12:00:00.000Z');
const verifiedAt = '2026-08-03T11:55:00.000Z';
const validUntil = '2026-08-04T11:55:00.000Z';
const digest = 'a'.repeat(64);

function embedded(overrides: JsonObject = {}): JsonObject {
  return {
    kind: 'secure-transmission.hybrid-pqc-capability-proof.v1',
    artifactSha256: digest,
    baseKeyExchange: 'X25519',
    additionalKeyExchange: 'ML-KEM-768',
    trafficCipher: 'AES-256-GCM',
    rekeyVerified: true,
    classicalOnlyDowngradeRejected: true,
    independentlyVerified: true,
    verifiedAt,
    validUntil,
    verifierName: 'Independent Demo Verifier',
    verifierKeyId: 'verifier-key-01',
    ...overrides,
  };
}

function record(overrides: Partial<PqcCapabilityEvidence> = {}): PqcCapabilityEvidence {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    artifact_sha256: digest,
    artifact_name: 'hybrid-pqc-proof.json',
    base_key_exchange: 'X25519',
    additional_key_exchange: 'ML-KEM-768',
    traffic_cipher: 'AES-256-GCM',
    rekey_verified: true,
    downgrade_rejection_verified: true,
    verifier_name: 'Independent Demo Verifier',
    verifier_key_id: 'verifier-key-01',
    verified_at: verifiedAt,
    valid_until: validUntil,
    evidence: embedded(),
    imported_at: verifiedAt,
    ...overrides,
  };
}

describe('hybrid-PQC capability evidence', () => {
  it('accepts only the exact complete hash-bound capability profile', () => {
    expect(() => validateVerifiedPqcEvidence({
      artifactSha256: digest,
      artifactName: 'hybrid-pqc-proof.json',
      verifiedAt,
      validUntil,
      verifierName: 'Independent Demo Verifier',
      verifierKeyId: 'verifier-key-01',
      evidence: embedded(),
    }, now)).not.toThrow();

    for (const mutation of [
      { additionalKeyExchange: 'ML-KEM-512' },
      { trafficCipher: 'AES-128-GCM' },
      { rekeyVerified: false },
      { classicalOnlyDowngradeRejected: false },
      { independentlyVerified: false },
      { artifactSha256: 'b'.repeat(64) },
      { verifierKeyId: 'different-key' },
    ]) {
      expect(() => validateVerifiedPqcEvidence({
        artifactSha256: digest,
        artifactName: 'hybrid-pqc-proof.json',
        verifiedAt,
        validUntil,
        verifierName: 'Independent Demo Verifier',
        verifierKeyId: 'verifier-key-01',
        evidence: embedded(mutation),
      }, now)).toThrowError(/PQC|must|bound|verifier/iu);
    }
  });

  it('rejects stale, future-dated, and expired imports', () => {
    const attempt = (from: string, until: string) => validateVerifiedPqcEvidence({
      artifactSha256: digest,
      artifactName: 'hybrid-pqc-proof.json',
      verifiedAt: from,
      validUntil: until,
      verifierName: 'Independent Demo Verifier',
      verifierKeyId: 'verifier-key-01',
      evidence: embedded({ verifiedAt: from, validUntil: until }),
    }, now);
    expect(() => attempt('2026-08-02T11:54:59.000Z', '2026-08-04T00:00:00.000Z')).toThrow(/stale/iu);
    expect(() => attempt('2026-08-03T12:05:01.000Z', '2026-08-04T00:00:00.000Z')).toThrow(/future/iu);
    expect(() => attempt('2026-08-03T11:00:00.000Z', '2026-08-03T12:00:00.000Z')).toThrow(/valid/iu);
  });

  it('never promotes a row whose embedded proof is missing or disagrees', () => {
    expect(isFreshVerifiedPqcEvidence(record(), now)).toBe(true);
    for (const evidence of [
      embedded({ independentlyVerified: false }),
      embedded({ additionalKeyExchange: 'UNKNOWN-AKE' }),
      embedded({ artifactSha256: 'b'.repeat(64) }),
      {},
    ]) {
      const tampered = record({ evidence });
      expect(isFreshVerifiedPqcEvidence(tampered, now)).toBe(false);
      expect(pqcEvidencePublicSummary(tampered, now).verified).toBe(false);
    }
  });

  it('rejects forged independent-verifier signatures', () => {
    const trusted = generateKeyPairSync('ed25519');
    const attacker = generateKeyPairSync('ed25519');
    const unsigned = embedded();
    delete unsigned.independentlyVerified;
    const validSignature = sign(null, Buffer.from(canonicalJson(unsigned)), trusted.privateKey).toString('base64url');
    expect(verifyIndependentPqcEvidenceEnvelope({ ...unsigned, signature: validSignature }, trusted.publicKey))
      .toMatchObject({ independentlyVerified: true });

    const forgedSignature = sign(null, Buffer.from(canonicalJson(unsigned)), attacker.privateKey).toString('base64url');
    expect(() => verifyIndependentPqcEvidenceEnvelope({ ...unsigned, signature: forgedSignature }, trusted.publicKey))
      .toThrow(/signature is invalid/iu);
    expect(() => verifyIndependentPqcEvidenceEnvelope({ ...unsigned, signature: validSignature.slice(1) }, trusted.publicKey))
      .toThrow(/signature/iu);
  });
});
