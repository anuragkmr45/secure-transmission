import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256 } from '../src/audit/canonical.js';
import {
  validateIntegrationSnapshotV2,
  type IntegrationSnapshotV2,
} from '../src/domain/integration-adapter.js';
import {
  canonicalSnapshotV2SignatureInput,
  IntegrationHttpSnapshotPollClient,
  type IntegrationFetchResponse,
} from '../src/domain/integration-polling-worker.js';
import type { JsonObject } from '../src/types.js';

const now = '2026-07-27T00:00:00.000Z';
const contractFixture = JSON.parse(readFileSync(
  new URL('../contracts/integrations/fixtures/hexshield-snapshot.v2.json', import.meta.url),
  'utf8',
)) as IntegrationSnapshotV2;

describe('HexShield v2 generation and projection-scope rollover', () => {
  it('accepts an application generation above the independent source generation while preserving bounds and scope checks', async () => {
    const keys = generateKeyPairSync('ed25519');
    const snapshot = signedFixture(3, keys.privateKey);
    setApplicationGeneration(snapshot, 12);
    resign(snapshot, keys.privateKey);

    expect(snapshot.sourceGeneration).toBe(3);
    expect((snapshot.data.applications as JsonObject[])[0]?.applicationGeneration).toBe(12);
    expect(() => validateIntegrationSnapshotV2(snapshot)).not.toThrow();

    const client = pollingClient({
      keys,
      currentScopeSha256: scopeDigest(snapshot),
      fetch: async () => jsonResponse(snapshot),
    });
    await expect(client.fetchSnapshot({ source: 'hexshield', afterGeneration: 2 }))
      .resolves.toMatchObject({ sourceGeneration: 3 });

    const unsafeGeneration = structuredClone(snapshot);
    (unsafeGeneration.data.applications as JsonObject[])[0]!.applicationGeneration = Number.MAX_SAFE_INTEGER + 1;
    resign(unsafeGeneration, keys.privateKey);
    expect(() => validateIntegrationSnapshotV2(unsafeGeneration)).toThrow(/closed commissioned schema|invalid application generation/u);

    const outOfScope = structuredClone(snapshot);
    (outOfScope.data.applications as JsonObject[])[0]!.applicationId = '22222222-2222-4222-8222-222222222222';
    resign(outOfScope, keys.privateKey);
    expect(() => validateIntegrationSnapshotV2(outOfScope)).toThrow(/outside its signed scope/u);
  });

  it('accepts only the commissioned current or next scope and rejects unsafe rollover configuration', async () => {
    const keys = generateKeyPairSync('ed25519');
    const current = signedFixture(7, keys.privateKey);
    const next = withScope(current, { tenants: ['treasury'] }, keys.privateKey);
    const unapproved = withScope(current, { tenants: ['unapproved'] }, keys.privateKey);
    let served = current;

    const client = pollingClient({
      keys,
      currentScopeSha256: scopeDigest(current),
      nextScopeSha256: scopeDigest(next),
      fetch: async () => jsonResponse(served),
    });

    await expect(client.fetchSnapshot({ source: 'hexshield', afterGeneration: 6 })).resolves.toEqual(current);
    served = next;
    await expect(client.fetchSnapshot({ source: 'hexshield', afterGeneration: 6 })).resolves.toEqual(next);
    served = unapproved;
    await expect(client.fetchSnapshot({ source: 'hexshield', afterGeneration: 6 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_PROJECTION_SCOPE_MISMATCH',
    });

    const endpoint = baseEndpoint(keys);
    expect(() => new IntegrationHttpSnapshotPollClient({
      endpoints: [{ ...endpoint, nextProjectionScopeSha256: scopeDigest(next) }],
      fetch: async () => jsonResponse(current),
    })).toThrow(/requires the current commissioned scope hash/u);
    expect(() => new IntegrationHttpSnapshotPollClient({
      endpoints: [{
        ...endpoint,
        expectedProjectionScopeSha256: scopeDigest(current),
        nextProjectionScopeSha256: scopeDigest(current),
      }],
      fetch: async () => jsonResponse(current),
    })).toThrow(/must be distinct/u);
  });
});

function signedFixture(sourceGeneration: number, privateKey: KeyObject): IntegrationSnapshotV2 {
  const snapshot = structuredClone(contractFixture);
  snapshot.sourceGeneration = sourceGeneration;
  snapshot.observedAt = now;
  snapshot.validUntil = new Date(Date.parse(now) + 60_000).toISOString();
  resign(snapshot, privateKey);
  return snapshot;
}

function setApplicationGeneration(snapshot: IntegrationSnapshotV2, generation: number): void {
  const application = (snapshot.data.applications as JsonObject[])[0]!;
  const certificate = application.certificate as JsonObject;
  const route = application.route as JsonObject;
  const xds = route.xds as JsonObject;
  const sds = route.sds as JsonObject;
  const change = application.change as JsonObject;
  application.applicationGeneration = generation;
  application.generation = generation;
  certificate.currentGeneration = generation;
  route.desiredGeneration = generation;
  route.deployedGeneration = generation;
  route.configuredGeneration = generation;
  xds.desiredGeneration = generation;
  sds.desiredGeneration = generation;
  change.generation = generation;
}

function withScope(
  input: IntegrationSnapshotV2,
  override: { tenants: string[] },
  privateKey: KeyObject,
): IntegrationSnapshotV2 {
  const snapshot = structuredClone(input);
  snapshot.projectionScope.tenants = [...override.tenants];
  resign(snapshot, privateKey);
  return snapshot;
}

function resign(snapshot: IntegrationSnapshotV2, privateKey: KeyObject): void {
  const digest = sha256(canonicalJson(snapshot.data));
  snapshot.payloadDigestSha256 = digest;
  snapshot.signature = {
    algorithm: 'Ed25519',
    keyId: 'hexshield-current',
    digestSha256: digest,
    signedAt: snapshot.observedAt,
    value: '',
  };
  snapshot.signature.value = sign(
    null,
    Buffer.from(canonicalSnapshotV2SignatureInput(snapshot)),
    privateKey,
  ).toString('base64url');
}

function scopeDigest(snapshot: IntegrationSnapshotV2): string {
  return sha256(canonicalJson(snapshot.projectionScope));
}

function baseEndpoint(keys: ReturnType<typeof generateKeyPairSync>) {
  return {
    source: 'hexshield' as const,
    schemaVersion: 2 as const,
    snapshotUrl: 'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot',
    allowedSigningKeyIds: ['hexshield-current'],
    allowedAlgorithms: ['Ed25519'] as const,
    signingPublicKeys: {
      'hexshield-current': keys.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    },
    requireCryptographicSignature: true,
  };
}

function pollingClient(input: {
  keys: ReturnType<typeof generateKeyPairSync>;
  currentScopeSha256: string;
  nextScopeSha256?: string;
  fetch: () => Promise<IntegrationFetchResponse>;
}): IntegrationHttpSnapshotPollClient {
  return new IntegrationHttpSnapshotPollClient({
    clock: () => Date.parse(now),
    endpoints: [{
      ...baseEndpoint(input.keys),
      expectedProjectionScopeSha256: input.currentScopeSha256,
      ...(input.nextScopeSha256 ? { nextProjectionScopeSha256: input.nextScopeSha256 } : {}),
    }],
    fetch: input.fetch,
  });
}

function jsonResponse(value: unknown): IntegrationFetchResponse {
  const bytes = Buffer.from(JSON.stringify(value), 'utf8');
  return {
    ok: true,
    status: 200,
    headers: {
      get(name: string): string | null {
        if (name.toLowerCase() === 'content-type') return 'application/json';
        if (name.toLowerCase() === 'cache-control') return 'no-store';
        return null;
      },
    },
    body: new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes);
        controller.close();
      },
    }),
  };
}
