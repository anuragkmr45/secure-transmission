import { DomainError } from '../errors.js';
import type { JsonObject, JsonValue, PqcCapabilityEvidence } from '../types.js';

export const PQC_EVIDENCE_MAX_AGE_MS = 24 * 60 * 60 * 1_000;

export interface VerifiedPqcEvidenceInput {
  artifactSha256: string;
  artifactName: string;
  verifiedAt: string;
  validUntil: string;
  verifierName: string;
  verifierKeyId: string;
  evidence: JsonObject;
}

export function validateVerifiedPqcEvidence(
  input: VerifiedPqcEvidenceInput,
  now = new Date(),
): void {
  const evidence = input.evidence;
  requireString(evidence.kind, 'kind', 'secure-transmission.hybrid-pqc-capability-proof.v1');
  requireString(evidence.baseKeyExchange, 'baseKeyExchange', 'X25519');
  requireString(evidence.additionalKeyExchange, 'additionalKeyExchange', 'ML-KEM-768');
  requireString(evidence.trafficCipher, 'trafficCipher', 'AES-256-GCM');
  requireTrue(evidence.rekeyVerified, 'rekeyVerified');
  requireTrue(evidence.classicalOnlyDowngradeRejected, 'classicalOnlyDowngradeRejected');
  requireTrue(evidence.independentlyVerified, 'independentlyVerified');
  if (!/^[a-f0-9]{64}$/u.test(input.artifactSha256)) {
    invalid('artifactSha256 must be a lowercase SHA-256 digest');
  }
  if (
    typeof evidence.artifactSha256 !== 'string'
    || evidence.artifactSha256 !== input.artifactSha256
  ) {
    invalid('Evidence is not bound to the imported artifact SHA-256');
  }
  requireString(evidence.verifiedAt, 'verifiedAt', input.verifiedAt);
  requireString(evidence.validUntil, 'validUntil', input.validUntil);
  requireString(evidence.verifierName, 'verifierName', input.verifierName);
  requireString(evidence.verifierKeyId, 'verifierKeyId', input.verifierKeyId);
  if (!safeLabel(input.artifactName, 200)) invalid('artifactName is invalid');
  if (!safeLabel(input.verifierName, 200)) invalid('verifierName is invalid');
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u.test(input.verifierKeyId)) {
    invalid('verifierKeyId is invalid');
  }
  const verifiedAt = Date.parse(input.verifiedAt);
  const validUntil = Date.parse(input.validUntil);
  if (!Number.isFinite(verifiedAt) || !Number.isFinite(validUntil)) {
    invalid('Evidence timestamps are invalid');
  }
  if (validUntil <= verifiedAt || validUntil - verifiedAt > 7 * PQC_EVIDENCE_MAX_AGE_MS) {
    invalid('Evidence validity window is invalid');
  }
  const nowMs = now.getTime();
  if (
    !Number.isFinite(nowMs)
    || verifiedAt > nowMs + 5 * 60 * 1_000
    || nowMs - verifiedAt > PQC_EVIDENCE_MAX_AGE_MS
    || validUntil <= nowMs
  ) {
    invalid('Evidence is stale, future-dated, or no longer valid');
  }
}

export function isFreshVerifiedPqcEvidence(
  evidence: PqcCapabilityEvidence | null,
  now = new Date(),
): boolean {
  if (!evidence) return false;
  const nowMs = now.getTime();
  const verifiedAt = Date.parse(evidence.verified_at);
  const validUntil = Date.parse(evidence.valid_until);
  return Number.isFinite(nowMs)
    && Number.isFinite(verifiedAt)
    && Number.isFinite(validUntil)
    && verifiedAt <= nowMs + 5 * 60 * 1_000
    && nowMs - verifiedAt <= PQC_EVIDENCE_MAX_AGE_MS
    && validUntil > nowMs
    && evidence.base_key_exchange === 'X25519'
    && evidence.additional_key_exchange === 'ML-KEM-768'
    && evidence.traffic_cipher === 'AES-256-GCM'
    && evidence.rekey_verified === true
    && evidence.downgrade_rejection_verified === true
    && embeddedEvidenceMatches(evidence);
}

function embeddedEvidenceMatches(evidence: PqcCapabilityEvidence): boolean {
  const embedded = evidence.evidence;
  return embedded.kind === 'secure-transmission.hybrid-pqc-capability-proof.v1'
    && embedded.artifactSha256 === evidence.artifact_sha256
    && embedded.baseKeyExchange === evidence.base_key_exchange
    && embedded.additionalKeyExchange === evidence.additional_key_exchange
    && embedded.trafficCipher === evidence.traffic_cipher
    && embedded.rekeyVerified === true
    && embedded.classicalOnlyDowngradeRejected === true
    && embedded.independentlyVerified === true
    && timestampMatches(embedded.verifiedAt, evidence.verified_at)
    && timestampMatches(embedded.validUntil, evidence.valid_until)
    && embedded.verifierName === evidence.verifier_name
    && embedded.verifierKeyId === evidence.verifier_key_id;
}

function timestampMatches(value: JsonValue | undefined, expected: string): boolean {
  return typeof value === 'string'
    && Number.isFinite(Date.parse(value))
    && Date.parse(value) === Date.parse(expected);
}

export function pqcEvidencePublicSummary(evidence: PqcCapabilityEvidence | null, now = new Date()) {
  const verified = isFreshVerifiedPqcEvidence(evidence, now);
  return {
    architecture_label: 'PQC-grade architecture',
    verified,
    state: verified ? 'hybrid-pqc-capability-verified' : 'verification-not-current',
    ...(evidence ? {
      evidence: {
        artifact_sha256: evidence.artifact_sha256,
        artifact_name: evidence.artifact_name,
        base_key_exchange: evidence.base_key_exchange,
        additional_key_exchange: evidence.additional_key_exchange,
        traffic_cipher: evidence.traffic_cipher,
        rekey_verified: evidence.rekey_verified,
        downgrade_rejection_verified: evidence.downgrade_rejection_verified,
        verifier_name: evidence.verifier_name,
        verifier_key_id: evidence.verifier_key_id,
        verified_at: evidence.verified_at,
        valid_until: evidence.valid_until,
      },
    } : {}),
    production_integration: {
      external_key_provider_contract: 'QRNG/CA/HSM provider supplies authenticated key and certificate lifecycle operations.',
      signing_provider: 'ML-DSA signing is supplied through the commissioned signing-provider boundary.',
      trust_roots: 'Offline trust roots authorize providers and verifier keys.',
      rotation: 'Provider keys, certificates, evidence, and trust roots rotate under audited change control.',
      downgrade_policy: 'Unknown or classical-only additional exchanges fail closed wherever hybrid protection is required.',
    },
  };
}

function requireString(value: JsonValue | undefined, field: string, exact: string): void {
  if (value !== exact) invalid(`${field} must be exactly ${exact}`);
}

function requireTrue(value: JsonValue | undefined, field: string): void {
  if (value !== true) invalid(`${field} must be true`);
}

function safeLabel(value: string, maximum: number): boolean {
  return value.length > 0 && value.length <= maximum && !/[\u0000-\u001f\u007f]/u.test(value);
}

function invalid(message: string): never {
  throw new DomainError('PQC_EVIDENCE_REJECTED', message, 422);
}
