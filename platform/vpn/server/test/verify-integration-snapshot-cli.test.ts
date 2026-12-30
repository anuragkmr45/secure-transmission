import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256 } from '../src/audit/canonical.js';
import {
  canonicalIntegrationPayload,
  type IntegrationSnapshot,
  type IntegrationSnapshotV1,
  type IntegrationSnapshotV2,
} from '../src/domain/integration-adapter.js';
import { canonicalSnapshotV2SignatureInput } from '../src/domain/integration-polling-worker.js';
import type { JsonObject } from '../src/types.js';

const serverDirectory = fileURLToPath(new URL('../', import.meta.url));
const keyId = 'hexdns-bootstrap-2026-08';
const observedAt = new Date(Date.now() - 1000).toISOString();
const hexShieldFixture = JSON.parse(readFileSync(
  join(serverDirectory, 'contracts', 'integrations', 'fixtures', 'hexshield-snapshot.v2.json'),
  'utf8',
)) as IntegrationSnapshotV2;
const verifierProcessTimeoutMs = 30_000;
const verifierSingleRunTestTimeoutMs = 45_000;
const verifierMultiRunTestTimeoutMs = 90_000;

describe('offline integration snapshot bootstrap verifier', () => {
  it('exposes the compiled offline verifier through the package script', () => {
    const packageJson = JSON.parse(readFileSync(join(serverDirectory, 'package.json'), 'utf8'));
    expect(packageJson.scripts['verify:integration-snapshot']).toBe(
      'node dist/cli/verify-integration-snapshot.js',
    );
  });

  it('emits an anchor only after strict shape, digest, pinned-key, and Ed25519 verification', () => {
    const directory = mkdtempSync(join(tmpdir(), 'st-integration-anchor-'));
    try {
      const signingKeys = generateKeyPairSync('ed25519');
      const unrelatedEmbeddedKeys = generateKeyPairSync('ed25519');
      const data = hexdnsProjection(12);
      const snapshot = signedSnapshot(data, signingKeys.privateKey, 'base64');
      snapshot.signature.publicKey = rawPublicKeyBase64(unrelatedEmbeddedKeys.publicKey);
      const paths = writeFixture(directory, snapshot, signingKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString());

      const result = runVerifier(paths);

      expect(result.status).toBe(0);
      const output = JSON.parse(result.stdout);
      expect(output).toMatchObject({
        approved: true,
        kind: 'secure-transmission.integration-bootstrap-anchor.v1',
        source: 'hexdns',
        schemaVersion: 1,
        signatureCoverage: 'data_only_v1',
        signatureAlgorithm: 'Ed25519',
        signingKeyId: keyId,
        signedPayloadGeneration: 12,
        bootstrapPayloadDigestSha256: snapshot.payloadDigestSha256,
        embeddedPublicKeyPresent: true,
        embeddedPublicKeyTrusted: false,
        unsignedEnvelope: {
          trustedForFreshness: false,
          sourceGeneration: 12,
          observedAt,
          validUntil: null,
        },
      });
      expect(output.warning).toMatch(/observedAt.*unsigned/u);
      expect(output.pinnedPublicKeySpkiSha256).toMatch(/^[a-f0-9]{64}$/u);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }, verifierSingleRunTestTimeoutMs);

  it('never trusts an embedded public key when an attacker re-signs tampered data', () => {
    const directory = mkdtempSync(join(tmpdir(), 'st-integration-anchor-'));
    try {
      const pinnedKeys = generateKeyPairSync('ed25519');
      const attackerKeys = generateKeyPairSync('ed25519');
      const tamperedData = hexdnsProjection(13);
      tamperedData.records = (tamperedData.records as JsonObject[]).map((record) => ({
        ...record,
        values: ['10.60.10.99'],
        rrset: ['10.60.10.99'],
        canonicalRRset: ['10.60.10.99'],
      }));
      const snapshot = signedSnapshot(tamperedData, attackerKeys.privateKey, 'base64url');
      snapshot.signature.publicKey = rawPublicKeyBase64(attackerKeys.publicKey);
      const paths = writeFixture(directory, snapshot, pinnedKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString());

      const result = runVerifier(paths);

      expect(result.status).toBe(1);
      expect(result.stdout).toBe('');
      expect(result.stderr).toMatch(/signature is invalid for the pinned public key/u);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }, verifierSingleRunTestTimeoutMs);

  it('refuses an empty generation-zero projection so first bootstrap cannot remain permanently unanchored', () => {
    const directory = mkdtempSync(join(tmpdir(), 'st-integration-anchor-'));
    try {
      const signingKeys = generateKeyPairSync('ed25519');
      const snapshot = signedSnapshot({ records: [], resolverViews: [] }, signingKeys.privateKey, 'base64url', 9_000);
      const paths = writeFixture(directory, snapshot, signingKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString());

      const result = runVerifier(paths);

      expect(result.status).toBe(1);
      expect(result.stderr).toMatch(/non-empty signed projection/u);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }, verifierSingleRunTestTimeoutMs);

  it('approves a HexShield v2 snapshot only after verifying its full envelope and scope', () => {
    const directory = mkdtempSync(join(tmpdir(), 'st-integration-v2-approval-'));
    try {
      const signingKeys = generateKeyPairSync('ed25519');
      const snapshot = signedHexShieldV2Snapshot(signingKeys.privateKey);
      const paths = writeFixture(
        directory,
        snapshot,
        signingKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      );

      const result = runVerifier(paths, 'hexshield', 'hexshield-v2-2026-08');

      expect(result.status).toBe(0);
      expect(JSON.parse(result.stdout)).toMatchObject({
        approved: true,
        kind: 'secure-transmission.integration-snapshot-approval.v2',
        source: 'hexshield',
        schemaVersion: 2,
        signatureCoverage: 'full_envelope_v2',
        signatureAlgorithm: 'Ed25519',
        signingKeyId: 'hexshield-v2-2026-08',
        sourceGeneration: 7,
        observedAt,
        validUntil: new Date(Date.parse(observedAt) + 300_000).toISOString(),
        payloadDigestSha256: snapshot.payloadDigestSha256,
        projectionScope: snapshot.projectionScope,
        projectionScopeSha256: sha256(canonicalJson(snapshot.projectionScope)),
        embeddedPublicKeyTrusted: false,
      });
      expect(JSON.parse(result.stdout).warning).toMatch(/classical.*not.*post-quantum/iu);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }, verifierSingleRunTestTimeoutMs);

  it('rejects HexShield v1 and expired or future-dated v2 commissioning artifacts', () => {
    const directory = mkdtempSync(join(tmpdir(), 'st-integration-v2-window-'));
    try {
      const signingKeys = generateKeyPairSync('ed25519');
      const publicKeyPem = signingKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const legacy = signedSnapshot(hexdnsProjection(7), signingKeys.privateKey, 'base64url');
      legacy.source = 'hexshield';
      let paths = writeFixture(directory, legacy, publicKeyPem);
      expect(runVerifier(paths, 'hexshield', keyId).stderr).toMatch(/requires full-envelope schema v2/u);

      const expired = signedHexShieldV2Snapshot(signingKeys.privateKey);
      expired.observedAt = new Date(Date.now() - 10 * 60_000).toISOString();
      expired.validUntil = new Date(Date.now() - 5 * 60_000).toISOString();
      resignV2(expired, signingKeys.privateKey);
      paths = writeFixture(directory, expired, publicKeyPem);
      expect(runVerifier(paths, 'hexshield', 'hexshield-v2-2026-08').stderr).toMatch(/expired, too old, future-dated/u);

      const future = signedHexShieldV2Snapshot(signingKeys.privateKey);
      future.observedAt = new Date(Date.now() + 2 * 60_000).toISOString();
      future.validUntil = new Date(Date.now() + 7 * 60_000).toISOString();
      resignV2(future, signingKeys.privateKey);
      paths = writeFixture(directory, future, publicKeyPem);
      expect(runVerifier(paths, 'hexshield', 'hexshield-v2-2026-08').stderr).toMatch(/expired, too old, future-dated/u);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  }, verifierMultiRunTestTimeoutMs);
});

function runVerifier(
  paths: { snapshotPath: string; publicKeyPath: string },
  expectedSource: 'hexdns' | 'hexshield' = 'hexdns',
  expectedKeyId = keyId,
) {
  return spawnSync(process.execPath, [
    '--import',
    'tsx',
    'src/cli/verify-integration-snapshot.ts',
    '--snapshot', paths.snapshotPath,
    '--public-key', paths.publicKeyPath,
    '--expected-source', expectedSource,
    '--expected-key-id', expectedKeyId,
  ], {
    cwd: serverDirectory,
    encoding: 'utf8',
    timeout: verifierProcessTimeoutMs,
  });
}

function writeFixture(directory: string, snapshot: IntegrationSnapshot, publicKeyPem: string) {
  const snapshotPath = join(directory, 'snapshot.json');
  const publicKeyPath = join(directory, 'hexdns-signing-public.pem');
  writeFileSync(snapshotPath, `${JSON.stringify(snapshot, null, 2)}\n`, 'utf8');
  writeFileSync(publicKeyPath, publicKeyPem, 'utf8');
  return { snapshotPath, publicKeyPath };
}

function signedHexShieldV2Snapshot(
  privateKey: ReturnType<typeof generateKeyPairSync>['privateKey'],
): IntegrationSnapshotV2 {
  const snapshot = structuredClone(hexShieldFixture);
  const applicationId = snapshot.projectionScope.applicationIds[0]!;
  const data = snapshot.data;
  const digest = sha256(canonicalIntegrationPayload('hexshield', data));
  Object.assign(snapshot, {
    observedAt,
    validUntil: new Date(Date.parse(observedAt) + 300_000).toISOString(),
    payloadDigestSha256: digest,
    data,
  });
  snapshot.projectionScope = {
    ...snapshot.projectionScope,
    applicationIds: [applicationId],
  };
  snapshot.signature = {
    algorithm: 'Ed25519',
    keyId: 'hexshield-v2-2026-08',
    digestSha256: digest,
    value: '',
    signedAt: observedAt,
  };
  snapshot.signature.value = sign(
    null,
    Buffer.from(canonicalSnapshotV2SignatureInput(snapshot)),
    privateKey,
  ).toString('base64url');
  return snapshot;
}

function resignV2(
  snapshot: IntegrationSnapshotV2,
  privateKey: ReturnType<typeof generateKeyPairSync>['privateKey'],
): void {
  snapshot.signature.signedAt = snapshot.observedAt;
  snapshot.signature.value = sign(
    null,
    Buffer.from(canonicalSnapshotV2SignatureInput(snapshot)),
    privateKey,
  ).toString('base64url');
}

function signedSnapshot(
  data: JsonObject,
  privateKey: ReturnType<typeof generateKeyPairSync>['privateKey'],
  encoding: 'base64' | 'base64url',
  envelopeGeneration = Number((data.records as JsonObject[] | undefined)?.[0]?.sourceGeneration ?? 0),
): IntegrationSnapshotV1 {
  const canonical = canonicalIntegrationPayload('hexdns', data);
  const digest = sha256(canonical);
  const signatureBytes = sign(null, Buffer.from(canonical), privateKey);
  return {
    source: 'hexdns',
    schemaVersion: 1,
    sourceGeneration: envelopeGeneration,
    observedAt,
    validUntil: null,
    payloadDigestSha256: digest,
    signature: {
      algorithm: 'Ed25519',
      keyId,
      digestSha256: digest,
      ...(encoding === 'base64'
        ? { signature: signatureBytes.toString('base64') }
        : { value: signatureBytes.toString('base64url') }),
    },
    data,
  };
}

function rawPublicKeyBase64(publicKey: ReturnType<typeof generateKeyPairSync>['publicKey']): string {
  const x = publicKey.export({ format: 'jwk' }).x;
  if (!x) throw new Error('test Ed25519 public key has no JWK x coordinate');
  return Buffer.from(x, 'base64url').toString('base64');
}

function hexdnsProjection(sourceGeneration: number): JsonObject {
  return {
    records: [{
      owner: 'finance.campus.internal',
      fqdn: 'finance.campus.internal',
      type: 'A',
      recordType: 'A',
      ttl: 60,
      values: ['10.60.10.20'],
      rrset: ['10.60.10.20'],
      canonicalRRset: ['10.60.10.20'],
      state: 'authoritatively_observed',
      sourceApplicationId: 'finance-portal',
      applicationId: 'finance-portal',
      applicationGeneration: '42',
      changeId: 'change-finance-42',
      sourceGeneration,
      removed: false,
      tombstone: null,
      auditEvidenceReference: 'zone_change_set:change-finance-42',
    }],
    resolverViews: [{ view: 'campus-internal', udp53: true, tcp53: true }],
  };
}
