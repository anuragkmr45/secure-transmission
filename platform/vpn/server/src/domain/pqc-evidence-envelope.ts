import { verify, type KeyObject } from 'node:crypto';
import { canonicalJson } from '../audit/canonical.js';
import { DomainError } from '../errors.js';
import type { JsonObject, JsonValue } from '../types.js';

export function verifyIndependentPqcEvidenceEnvelope(
  value: JsonValue,
  verifierPublicKey: KeyObject,
): JsonObject {
  if (!value || Array.isArray(value) || typeof value !== 'object') {
    rejected('Independent verification must be a JSON object');
  }
  if (verifierPublicKey.asymmetricKeyType !== 'ed25519') {
    rejected('Independent verifier public key must be Ed25519');
  }
  const signature = value.signature;
  if (typeof signature !== 'string' || !/^[A-Za-z0-9_-]{80,100}$/u.test(signature)) {
    rejected('Independent verifier signature is malformed');
  }
  const signed: JsonObject = { ...value };
  delete signed.signature;
  if (!verify(
    null,
    Buffer.from(canonicalJson(signed)),
    verifierPublicKey,
    Buffer.from(signature, 'base64url'),
  )) {
    rejected('Independent verifier signature is invalid');
  }
  return { ...signed, independentlyVerified: true };
}

function rejected(message: string): never {
  throw new DomainError('PQC_EVIDENCE_SIGNATURE_REJECTED', message, 422);
}
