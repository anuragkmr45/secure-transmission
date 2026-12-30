import { createHash, createPublicKey, verify } from 'node:crypto';
import { lstatSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { canonicalJson, sha256 } from '../audit/canonical.js';
import {
  canonicalIntegrationPayload,
  validateIntegrationSnapshot,
  type IntegrationAdapterSource,
  type IntegrationProjectionScope,
  type IntegrationSnapshot,
} from '../domain/integration-adapter.js';
import {
  canonicalSnapshotV2SignatureInput,
  deriveSignedSnapshotGeneration,
} from '../domain/integration-polling-worker.js';
import { assertNoDuplicateJsonObjectKeys } from '../domain/strict-json.js';

const MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024;
const MAX_PUBLIC_KEY_BYTES = 64 * 1024;
const MAXIMUM_V2_SNAPSHOT_AGE_MS = 5 * 60 * 1000;
const MAXIMUM_FUTURE_CLOCK_SKEW_MS = 60 * 1000;
const SIGNING_KEY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u;

export interface VerifiedIntegrationBootstrapAnchor {
  approved: true;
  kind: 'secure-transmission.integration-bootstrap-anchor.v1';
  source: IntegrationAdapterSource;
  schemaVersion: 1;
  signatureCoverage: 'data_only_v1';
  signatureAlgorithm: 'Ed25519';
  signingKeyId: string;
  pinnedPublicKeySpkiSha256: string;
  signedPayloadGeneration: number;
  bootstrapPayloadDigestSha256: string;
  embeddedPublicKeyPresent: boolean;
  embeddedPublicKeyTrusted: false;
  unsignedEnvelope: {
    trustedForFreshness: false;
    sourceGeneration: number;
    observedAt: string;
    validUntil: string | null;
  };
  warning: string;
}

export interface VerifiedIntegrationSnapshotV2Approval {
  approved: true;
  kind: 'secure-transmission.integration-snapshot-approval.v2';
  source: 'hexshield';
  schemaVersion: 2;
  signatureCoverage: 'full_envelope_v2';
  signatureAlgorithm: 'Ed25519';
  signingKeyId: string;
  pinnedPublicKeySpkiSha256: string;
  sourceGeneration: number;
  observedAt: string;
  validUntil: string;
  payloadDigestSha256: string;
  projectionScope: IntegrationProjectionScope;
  projectionScopeSha256: string;
  embeddedPublicKeyPresent: boolean;
  embeddedPublicKeyTrusted: false;
  warning: string;
}

export type VerifiedIntegrationSnapshot =
  | VerifiedIntegrationBootstrapAnchor
  | VerifiedIntegrationSnapshotV2Approval;

export function verifyIntegrationSnapshotForBootstrap(input: {
  snapshot: unknown;
  expectedSource: IntegrationAdapterSource;
  expectedSigningKeyId: string;
  pinnedPublicKeyPem: string;
  verificationTimeMs?: number;
}): VerifiedIntegrationSnapshot {
  if (!SIGNING_KEY_ID_PATTERN.test(input.expectedSigningKeyId)) {
    throw new Error('Expected integration signing key ID is invalid');
  }
  assertStrictSnapshotShape(input.snapshot);
  const snapshot = input.snapshot as IntegrationSnapshot;
  validateIntegrationSnapshot(snapshot);
  if (snapshot.source !== input.expectedSource) {
    throw new Error('Integration snapshot source does not match --expected-source');
  }
  if (input.expectedSource === 'hexshield' && snapshot.schemaVersion !== 2) {
    throw new Error('HexShield commissioning requires full-envelope schema v2');
  }
  if (input.expectedSource === 'hexdns' && snapshot.schemaVersion !== 1) {
    throw new Error('HexDNS commissioning currently requires signed-data schema v1');
  }
  if (snapshot.schemaVersion === 2) {
    const verificationTimeMs = input.verificationTimeMs ?? Date.now();
    const observedAtMs = Date.parse(snapshot.observedAt);
    const validUntilMs = Date.parse(snapshot.validUntil);
    if (
      !Number.isSafeInteger(verificationTimeMs)
      || observedAtMs > verificationTimeMs + MAXIMUM_FUTURE_CLOCK_SKEW_MS
      || observedAtMs < verificationTimeMs - MAXIMUM_V2_SNAPSHOT_AGE_MS
      || validUntilMs <= verificationTimeMs
    ) {
      throw new Error('HexShield v2 snapshot is expired, too old, future-dated, or outside the verification window');
    }
  }
  if (snapshot.signature.algorithm !== 'Ed25519') {
    throw new Error('Integration snapshot approval requires an Ed25519 signature');
  }
  if (snapshot.signature.keyId !== input.expectedSigningKeyId) {
    throw new Error('Integration snapshot signing key ID is not the pinned expected key ID');
  }

  let pinnedPublicKey: ReturnType<typeof createPublicKey>;
  try {
    pinnedPublicKey = createPublicKey(input.pinnedPublicKeyPem);
  } catch {
    throw new Error('Pinned integration public key is invalid');
  }
  if (pinnedPublicKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Pinned integration public key must be Ed25519');
  }
  const signatureBytes = snapshot.signature.value
    ? Buffer.from(snapshot.signature.value, 'base64url')
    : snapshot.signature.signature
      ? Buffer.from(snapshot.signature.signature, 'base64')
      : null;
  if (!signatureBytes || signatureBytes.byteLength !== 64) {
    throw new Error('Integration snapshot is missing canonical Ed25519 signature bytes');
  }
  const canonicalData = canonicalIntegrationPayload(snapshot.source, snapshot.data);
  const signedBytes = Buffer.from(
    snapshot.schemaVersion === 2
      ? canonicalSnapshotV2SignatureInput(snapshot)
      : canonicalData,
  );
  if (!verify(null, signedBytes, pinnedPublicKey, signatureBytes)) {
    throw new Error('Integration snapshot Ed25519 signature is invalid for the pinned public key');
  }

  const verifiedDigest = sha256(canonicalData);
  if (verifiedDigest !== snapshot.payloadDigestSha256.toLowerCase()) {
    throw new Error('Integration snapshot payload digest does not match the verified signed data');
  }
  const publicKeyDer = pinnedPublicKey.export({ type: 'spki', format: 'der' });
  const pinnedPublicKeySpkiSha256 = createHash('sha256').update(publicKeyDer).digest('hex');
  if (snapshot.schemaVersion === 2) {
    return {
      approved: true,
      kind: 'secure-transmission.integration-snapshot-approval.v2',
      source: snapshot.source,
      schemaVersion: 2,
      signatureCoverage: 'full_envelope_v2',
      signatureAlgorithm: 'Ed25519',
      signingKeyId: input.expectedSigningKeyId,
      pinnedPublicKeySpkiSha256,
      sourceGeneration: snapshot.sourceGeneration,
      observedAt: snapshot.observedAt,
      validUntil: snapshot.validUntil,
      payloadDigestSha256: verifiedDigest,
      projectionScope: snapshot.projectionScope,
      projectionScopeSha256: sha256(canonicalJson(snapshot.projectionScope)),
      embeddedPublicKeyPresent: snapshot.signature.publicKey !== undefined,
      embeddedPublicKeyTrusted: false,
      warning: 'Schema v2 binds the full envelope and projection scope. Ed25519 is classical cryptography and must not be described as post-quantum.',
    };
  }

  const signedPayloadGeneration = deriveSignedSnapshotGeneration(snapshot);
  if (signedPayloadGeneration < 1) {
    throw new Error('Bootstrap anchor approval requires a non-empty signed projection with a positive generation');
  }
  if (snapshot.sourceGeneration < signedPayloadGeneration) {
    throw new Error('Unsigned envelope generation is behind the signed payload generation');
  }
  return {
    approved: true,
    kind: 'secure-transmission.integration-bootstrap-anchor.v1',
    source: snapshot.source,
    schemaVersion: 1,
    signatureCoverage: 'data_only_v1',
    signatureAlgorithm: 'Ed25519',
    signingKeyId: input.expectedSigningKeyId,
    pinnedPublicKeySpkiSha256,
    signedPayloadGeneration,
    bootstrapPayloadDigestSha256: verifiedDigest,
    embeddedPublicKeyPresent: snapshot.signature.publicKey !== undefined,
    embeddedPublicKeyTrusted: false,
    unsignedEnvelope: {
      trustedForFreshness: false,
      sourceGeneration: snapshot.sourceGeneration,
      observedAt: snapshot.observedAt,
      validUntil: snapshot.validUntil ?? null,
    },
    warning: 'Schema v1 signs data only. observedAt, validUntil, and envelope sourceGeneration are unsigned and are not approved as freshness controls.',
  };
}

function assertStrictSnapshotShape(value: unknown): asserts value is IntegrationSnapshot {
  const snapshot = strictObject(value, 'Integration snapshot');
  if (snapshot.schemaVersion === 2) {
    assertExactKeys(
      snapshot,
      ['source', 'schemaVersion', 'sourceGeneration', 'observedAt', 'validUntil', 'payloadDigestSha256', 'projectionScope', 'signature', 'data'],
      [],
      'Integration snapshot',
    );
    const scope = strictObject(snapshot.projectionScope, 'Integration snapshot projection scope');
    assertExactKeys(scope, ['sites', 'environments', 'zones', 'applicationIds', 'tenants'], [], 'Integration snapshot projection scope');
  } else {
    assertExactKeys(
      snapshot,
      ['source', 'schemaVersion', 'sourceGeneration', 'observedAt', 'payloadDigestSha256', 'signature', 'data'],
      ['validUntil'],
      'Integration snapshot',
    );
  }
  const signature = strictObject(snapshot.signature, 'Integration snapshot signature');
  assertExactKeys(
    signature,
    ['algorithm', 'keyId', 'digestSha256'],
    ['value', 'signature', 'publicKey', 'issuedAt', 'signedAt'],
    'Integration snapshot signature',
  );
  const data = strictObject(snapshot.data, 'Integration snapshot data');
  const dataKeys = Object.keys(data);
  if (dataKeys.length > 100 || dataKeys.some((key) => key.length < 1 || key.length > 100)) {
    throw new Error('Integration snapshot data has invalid top-level property bounds');
  }
}

function strictObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function assertExactKeys(
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[],
  label: string,
): void {
  const allowed = new Set([...required, ...optional]);
  if (required.some((key) => !Object.hasOwn(value, key)) || Object.keys(value).some((key) => !allowed.has(key))) {
    throw new Error(`${label} does not match the strict snapshot schema`);
  }
}

function parseArguments(args: string[]): {
  snapshotPath: string;
  publicKeyPath: string;
  expectedSource: IntegrationAdapterSource;
  expectedSigningKeyId: string;
} {
  const allowed = new Set(['snapshot', 'public-key', 'expected-source', 'expected-key-id']);
  const values = new Map<string, string>();
  for (let index = 0; index < args.length; index += 2) {
    const option = args[index];
    const value = args[index + 1];
    if (!option?.startsWith('--') || !value || value.startsWith('--')) {
      throw new Error('Arguments must be --name value pairs');
    }
    const name = option.slice(2);
    if (!allowed.has(name)) throw new Error(`Unknown argument --${name}`);
    if (values.has(name)) throw new Error(`Duplicate argument --${name}`);
    if (value.includes('\0')) throw new Error(`--${name} contains an invalid NUL byte`);
    values.set(name, value);
  }
  for (const name of allowed) {
    if (!values.has(name)) throw new Error(`--${name} is required`);
  }
  const expectedSource = values.get('expected-source');
  if (expectedSource !== 'hexdns' && expectedSource !== 'hexshield') {
    throw new Error('--expected-source must be hexdns or hexshield');
  }
  return {
    snapshotPath: values.get('snapshot')!,
    publicKeyPath: values.get('public-key')!,
    expectedSource,
    expectedSigningKeyId: values.get('expected-key-id')!,
  };
}

function readBoundedRegularFile(path: string, maximumBytes: number, label: string): Buffer {
  const metadata = lstatSync(path);
  if (!metadata.isFile() || metadata.isSymbolicLink()) {
    throw new Error(`${label} must be a regular non-symlink file`);
  }
  if (metadata.size < 1 || metadata.size > maximumBytes) {
    throw new Error(`${label} size is outside the accepted bound`);
  }
  return readFileSync(path);
}

export function runIntegrationSnapshotVerifierCli(args: string[]): VerifiedIntegrationSnapshot {
  const parsed = parseArguments(args);
  const snapshotBytes = readBoundedRegularFile(parsed.snapshotPath, MAX_SNAPSHOT_BYTES, 'Snapshot file');
  let snapshot: unknown;
  try {
    const snapshotText = new TextDecoder('utf-8', { fatal: true }).decode(snapshotBytes);
    assertNoDuplicateJsonObjectKeys(snapshotText);
    snapshot = JSON.parse(snapshotText) as unknown;
  } catch {
    throw new Error('Snapshot file is not valid unambiguous JSON (duplicate object keys are forbidden)');
  }
  const publicKeyPem = readBoundedRegularFile(parsed.publicKeyPath, MAX_PUBLIC_KEY_BYTES, 'Pinned public-key file')
    .toString('utf8');
  return verifyIntegrationSnapshotForBootstrap({
    snapshot,
    expectedSource: parsed.expectedSource,
    expectedSigningKeyId: parsed.expectedSigningKeyId,
    pinnedPublicKeyPem: publicKeyPem,
  });
}

function isMainModule(): boolean {
  return process.argv[1] === fileURLToPath(import.meta.url);
}

if (isMainModule()) {
  try {
    const result = runIntegrationSnapshotVerifierCli(process.argv.slice(2));
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
