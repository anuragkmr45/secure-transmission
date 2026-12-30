import { createHash, createPublicKey } from 'node:crypto';
import { basename, resolve } from 'node:path';
import { lstatSync, readFileSync } from 'node:fs';
import { AuditService } from '../audit/service.js';
import { loadConfig } from '../config.js';
import { createPool } from '../db.js';
import { validateVerifiedPqcEvidence } from '../domain/pqc-capability-evidence.js';
import { verifyIndependentPqcEvidenceEnvelope } from '../domain/pqc-evidence-envelope.js';
import { assertSchemaCompatible } from '../schema-compatibility.js';
import { PostgresStore } from '../store/postgres.js';
import type { JsonObject, JsonValue } from '../types.js';

function argument(name: string): string {
  const index = process.argv.indexOf(`--${name}`);
  const value = index < 0 ? null : process.argv[index + 1];
  if (!value || value.startsWith('--')) throw new Error(`--${name} is required`);
  return value;
}

function regularFile(path: string, label: string): Buffer {
  const metadata = lstatSync(path);
  if (!metadata.isFile() || metadata.isSymbolicLink()) {
    throw new Error(`${label} must be a regular non-symlink file`);
  }
  return readFileSync(path);
}

function object(value: JsonValue, label: string): JsonObject {
  if (!value || Array.isArray(value) || typeof value !== 'object') {
    throw new Error(`${label} must be a JSON object`);
  }
  return value;
}

const artifactPath = resolve(argument('artifact'));
const verificationPath = resolve(argument('verification'));
const verifierPublicKeyPath = resolve(argument('verifier-public-key'));
const artifact = regularFile(artifactPath, 'artifact');
const verificationBytes = regularFile(verificationPath, 'verification');
const verifierPublicKey = createPublicKey(regularFile(verifierPublicKeyPath, 'verifier public key'));
if (verifierPublicKey.asymmetricKeyType !== 'ed25519') {
  throw new Error('Verifier public key must be Ed25519');
}

const parsed = object(JSON.parse(verificationBytes.toString('utf8')) as JsonValue, 'verification');
const evidence = verifyIndependentPqcEvidenceEnvelope(parsed, verifierPublicKey);

const artifactSha256 = createHash('sha256').update(artifact).digest('hex');
const verifiedAt = typeof parsed.verifiedAt === 'string' ? parsed.verifiedAt : '';
const validUntil = typeof parsed.validUntil === 'string' ? parsed.validUntil : '';
const verifierName = typeof parsed.verifierName === 'string' ? parsed.verifierName : '';
const verifierKeyId = typeof parsed.verifierKeyId === 'string' ? parsed.verifierKeyId : '';
validateVerifiedPqcEvidence({
  artifactSha256,
  artifactName: basename(artifactPath),
  verifiedAt,
  validUntil,
  verifierName,
  verifierKeyId,
  evidence,
});

const config = loadConfig();
const store = new PostgresStore(createPool(config.database));
const audit = new AuditService(store, config.fieldEncryptionKey);
try {
  await assertSchemaCompatible(store, config.migrationsDir);
  const created = await audit.mutate({
    actor_type: 'system',
    actor_id: 'pqc-evidence-importer',
    action: 'pqc.capability_evidence.import',
    resource_type: 'pqc_capability_evidence',
    result: 'success',
    details: {
      artifact_sha256: artifactSha256,
      verifier_name: verifierName,
      verifier_key_id: verifierKeyId,
    },
  }, (transaction) => transaction.createPqcCapabilityEvidence({
    artifact_sha256: artifactSha256,
    artifact_name: basename(artifactPath),
    verifier_name: verifierName,
    verifier_key_id: verifierKeyId,
    verified_at: verifiedAt,
    valid_until: validUntil,
    evidence,
  }));
  process.stdout.write(`${JSON.stringify({
    imported: true,
    id: created.id,
    artifact_sha256: created.artifact_sha256,
    verified_at: created.verified_at,
    valid_until: created.valid_until,
  })}\n`);
} finally {
  await store.close();
}
