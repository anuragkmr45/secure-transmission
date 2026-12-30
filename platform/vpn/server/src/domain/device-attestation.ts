import { createPublicKey, verify as verifySignature } from 'node:crypto';
import { DomainError } from '../errors.js';
import type { AppConfig } from '../config.js';
import type { DeviceCertificateEnrollmentBody } from '../schemas.js';

export const RaSignedDeviceAttestationFormat = 'secure-transmission.ra-attestation-verdict.v1';

type DeviceAttestationVerifierConfig =
  NonNullable<NonNullable<AppConfig['deviceCertificateAuthority']>['attestationVerifier']>;

type DeviceAttestationEvidence = DeviceCertificateEnrollmentBody['attestation'];

interface DeviceEnrollmentAttestationInput {
  config: DeviceAttestationVerifierConfig;
  attestation: DeviceAttestationEvidence;
  deviceId: string;
  csrSha256: string;
  publicKeySpkiSha256: string;
  now?: Date;
}

interface RaSignedAttestationVerdict {
  version: 1;
  device_id: string;
  csr_sha256: string;
  public_key_spki_sha256: string;
  verdict: 'approved';
  issued_at: string;
  expires_at: string;
}

export function verifyDeviceEnrollmentAttestation(input: DeviceEnrollmentAttestationInput): void {
  const attestation = input.attestation;
  if (attestation === null) {
    throw rejected('Device certificate enrollment requires attestation evidence approved by the commissioned verifier.');
  }
  if (attestation.format !== RaSignedDeviceAttestationFormat) {
    throw rejected('The device attestation format is not accepted by this verifier.');
  }

  const statement = decodeBase64Url(attestation.statement, 'device attestation statement');
  const signature = decodeBase64Url(
    requiredMetadata(attestation.metadata, 'ra_signature'),
    'device attestation signature',
  );
  const signatureKeyId = requiredMetadata(attestation.metadata, 'ra_signature_key_id');
  const signatureAlgorithm = requiredMetadata(attestation.metadata, 'ra_signature_alg');
  if (signatureKeyId !== input.config.keyId) {
    throw rejected('The device attestation signature key id is not trusted.');
  }
  if (signatureAlgorithm !== 'Ed25519') {
    throw rejected('The device attestation signature algorithm is not accepted.');
  }
  if (!verifySignature(
    null,
    signaturePayload(statement),
    createPublicKey(input.config.publicKeyPem),
    signature,
  )) {
    throw rejected('The device attestation signature is invalid.');
  }

  const verdict = parseStatement(statement);
  if (verdict.device_id !== input.deviceId) {
    throw rejected('The device attestation verdict is not bound to this registered device.');
  }
  if (verdict.csr_sha256 !== input.csrSha256) {
    throw rejected('The device attestation verdict is not bound to this CSR.');
  }
  if (verdict.public_key_spki_sha256 !== input.publicKeySpkiSha256) {
    throw rejected('The device attestation verdict is not bound to this CSR public key.');
  }

  const now = input.now?.getTime() ?? Date.now();
  const issuedAt = Date.parse(verdict.issued_at);
  const expiresAt = Date.parse(verdict.expires_at);
  if (!Number.isFinite(issuedAt) || !Number.isFinite(expiresAt) || expiresAt <= issuedAt) {
    throw rejected('The device attestation verdict validity window is invalid.');
  }
  const skewMs = input.config.maxClockSkewSeconds * 1_000;
  const maximumAgeMs = input.config.maxStatementAgeSeconds * 1_000;
  if (issuedAt > now + skewMs) {
    throw rejected('The device attestation verdict was issued in the future.');
  }
  if (now > expiresAt + skewMs) {
    throw rejected('The device attestation verdict is expired.');
  }
  if (now - issuedAt > maximumAgeMs + skewMs) {
    throw rejected('The device attestation verdict is too old.');
  }
}

export function deviceAttestationSignaturePayload(statement: Buffer): Buffer {
  return signaturePayload(statement);
}

function signaturePayload(statement: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from(`${RaSignedDeviceAttestationFormat}\n`, 'utf8'),
    statement,
  ]);
}

function parseStatement(statement: Buffer): RaSignedAttestationVerdict {
  let parsed: unknown;
  try {
    parsed = JSON.parse(statement.toString('utf8'));
  } catch {
    throw rejected('The device attestation statement is not valid JSON.');
  }
  if (!isRecord(parsed)) {
    throw rejected('The device attestation statement is malformed.');
  }
  const allowedKeys = new Set([
    'version',
    'device_id',
    'csr_sha256',
    'public_key_spki_sha256',
    'verdict',
    'issued_at',
    'expires_at',
  ]);
  if (Object.keys(parsed).some((key) => !allowedKeys.has(key))) {
    throw rejected('The device attestation statement contains unsupported fields.');
  }
  if (
    parsed.version !== 1 ||
    typeof parsed.device_id !== 'string' ||
    typeof parsed.csr_sha256 !== 'string' ||
    typeof parsed.public_key_spki_sha256 !== 'string' ||
    parsed.verdict !== 'approved' ||
    typeof parsed.issued_at !== 'string' ||
    typeof parsed.expires_at !== 'string'
  ) {
    throw rejected('The device attestation statement is malformed.');
  }
  if (
    !/^[0-9a-f]{64}$/u.test(parsed.csr_sha256) ||
    !/^[0-9a-f]{64}$/u.test(parsed.public_key_spki_sha256)
  ) {
    throw rejected('The device attestation statement hashes are invalid.');
  }
  return parsed as unknown as RaSignedAttestationVerdict;
}

function requiredMetadata(metadata: Record<string, string>, key: string): string {
  const value = metadata[key];
  if (!value) {
    throw rejected(`The device attestation metadata is missing ${key}.`);
  }
  return value;
}

function decodeBase64Url(value: string, label: string): Buffer {
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.length === 0 || decoded.toString('base64url') !== value) {
    throw rejected(`The ${label} is not canonical base64url.`);
  }
  return decoded;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function rejected(message: string): DomainError {
  return new DomainError('DEVICE_ATTESTATION_REJECTED', message, 403);
}
