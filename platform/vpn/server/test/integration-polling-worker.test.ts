import { describe, expect, it } from 'vitest';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { canonicalJson, sha256 } from '../src/audit/canonical.js';
import {
  canonicalIntegrationPayload,
  IntegrationAdapterEngine,
  type IntegrationAdapterSource,
  type IntegrationSnapshotV1,
  type IntegrationSnapshotV2,
} from '../src/domain/integration-adapter.js';
import {
  canonicalSnapshotV2SignatureInput,
  IntegrationHttpSnapshotPollClient,
  IntegrationPollingWorker,
  type IntegrationFetch,
  type IntegrationFetchResponse,
} from '../src/domain/integration-polling-worker.js';
import type { JsonObject } from '../src/types.js';

const now = '2026-07-27T00:00:00.000Z';
const hexShieldV2ContractFixture = JSON.parse(readFileSync(
  new URL('../contracts/integrations/fixtures/hexshield-snapshot.v2.json', import.meta.url),
  'utf8',
)) as IntegrationSnapshotV2;

describe('integration HTTP snapshot poll client and worker', () => {
  it('polls an exact HTTPS snapshot endpoint, validates contract metadata, and preserves after-generation semantics', async () => {
    const fixture = snapshot('hexshield', 42, hexshieldProjection(), 'hexshield-signing-v1');
    const requested: Array<{ url: string; afterGeneration: string; source: string }> = [];
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{
        source: 'hexshield',
        snapshotUrl: 'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot',
        allowedSigningKeyIds: ['hexshield-signing-v1'],
        maxBodyBytes: 64 * 1024,
      }],
      fetch: async (url, init) => {
        requested.push({
          url,
          afterGeneration: init.headers['x-secure-transmission-after-generation'] ?? '',
          source: init.headers['x-secure-transmission-source'] ?? '',
        });
        expect(init.method).toBe('GET');
        expect(init.redirect).toBe('error');
        expect(init.headers.accept).toBe('application/json');
        return jsonResponse(fixture);
      },
    });

    const result = await client.fetchSnapshot({ source: 'hexshield', afterGeneration: 41 });

    expect(result).toEqual(fixture);
    expect(requested).toEqual([{
      url: 'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot?after_generation=41&schema_version=1',
      afterGeneration: '41',
      source: 'hexshield',
    }]);
  });

  it('rejects unsafe polling endpoint configuration before any external request can be made', () => {
    expect(() => new IntegrationHttpSnapshotPollClient({
      endpoints: [{
        source: 'hexdns',
        snapshotUrl: 'http://hexdns.integration.internal/snapshot',
        allowedSigningKeyIds: ['hexdns-signing-v1'],
      }],
      fetch: failingFetch,
    })).toThrow(/HTTPS/u);

    expect(() => new IntegrationHttpSnapshotPollClient({
      endpoints: [{
        source: 'hexdns',
        snapshotUrl: 'https://user:pass@hexdns.integration.internal/snapshot?token=never',
        allowedSigningKeyIds: ['hexdns-signing-v1'],
      }],
      fetch: failingFetch,
    })).toThrow(/credentials, query, or fragment/u);

    expect(() => new IntegrationHttpSnapshotPollClient({
      endpoints: [{
        source: 'hexdns',
        snapshotUrl: 'https://hexdns.integration.internal/snapshot',
        allowedSigningKeyIds: ['hexdns-signing-v1'],
        bootstrapPayloadDigestSha256: 'not-a-sha256-digest',
      }],
      fetch: failingFetch,
    })).toThrow(/bootstrap payload digest/u);
  });

  it('requires exact HTTP 200, no-store, and an uncompressed snapshot body', async () => {
    const fixture = snapshot('hexdns', 1, hexdnsProjection(), 'hexdns-signing-v1');
    const endpoint = {
      source: 'hexdns' as const,
      snapshotUrl: 'https://hexdns.integration.internal/api/v1/integrations/secure-transmission/snapshot',
      allowedSigningKeyIds: ['hexdns-signing-v1'],
      bootstrapPayloadDigestSha256: fixture.payloadDigestSha256,
    };
    const body = JSON.stringify(fixture);

    const acceptedStatusClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now), endpoints: [endpoint],
      fetch: async () => rawResponse(body, {
        'content-type': 'application/json',
        'cache-control': 'no-store',
      }, 202, true),
    });
    await expect(acceptedStatusClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_HTTP_STATUS',
    });

    const cacheableClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now), endpoints: [endpoint],
      fetch: async () => rawResponse(body, { 'content-type': 'application/json' }),
    });
    await expect(cacheableClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_CACHE_POLICY_INVALID',
    });

    const compressedClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now), endpoints: [endpoint],
      fetch: async () => rawResponse(body, {
        'content-type': 'application/json',
        'cache-control': 'no-store',
        'content-encoding': 'gzip',
      }),
    });
    await expect(compressedClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_CONTENT_ENCODING_FORBIDDEN',
    });

    const stalledBodyClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now), endpoints: [{ ...endpoint, requestTimeoutMs: 500 }],
      fetch: async () => ({
        ok: true,
        status: 200,
        headers: {
          get(name) {
            if (name.toLowerCase() === 'content-type') return 'application/json';
            if (name.toLowerCase() === 'cache-control') return 'no-store';
            return null;
          },
        },
        body: new ReadableStream<Uint8Array>(),
      }),
    });
    await expect(stalledBodyClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_FETCH_FAILED',
    });
  });

  it('rejects unknown signing keys, source mismatch, oversized bodies, and forbidden key material', async () => {
    const baseEndpoint = {
      source: 'hexdns' as const,
      snapshotUrl: 'https://hexdns.integration.internal/api/v1/integrations/securetransmission/snapshot',
      allowedSigningKeyIds: ['hexdns-signing-v1'],
      maxBodyBytes: 4096,
    };

    const unknownKeyClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [baseEndpoint],
      fetch: async () => jsonResponse(snapshot('hexdns', 7, hexdnsProjection(), 'attacker-signing-key')),
    });
    await expect(unknownKeyClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toThrow(/not allow-listed/u);

    const sourceMismatchClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [baseEndpoint],
      fetch: async () => jsonResponse(snapshot('hexshield', 7, hexshieldProjection(), 'hexdns-signing-v1')),
    });
    await expect(sourceMismatchClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toThrow(/source does not match/u);

    const oversizedClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{ ...baseEndpoint, maxBodyBytes: 1024 }],
      fetch: async () => rawResponse('{"data":"' + 'x'.repeat(2048) + '"}', {
        'content-type': 'application/json',
        'cache-control': 'no-store',
        'content-length': '2059',
      }),
    });
    await expect(oversizedClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toThrow(/too large/u);

    const chunkedOversizedClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{ ...baseEndpoint, maxBodyBytes: 1024 }],
      fetch: async () => rawResponse('{"data":"' + 'x'.repeat(2048) + '"}', {
        'content-type': 'application/json',
        'cache-control': 'no-store',
      }),
    });
    await expect(chunkedOversizedClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 }))
      .rejects.toMatchObject({ code: 'INTEGRATION_POLL_BODY_TOO_LARGE' });

    const ambiguousLengthClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [baseEndpoint],
      fetch: async () => rawResponse('{}', {
        'content-type': 'application/json',
        'cache-control': 'no-store',
        'content-length': '2, 2',
      }),
    });
    await expect(ambiguousLengthClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 }))
      .rejects.toMatchObject({ code: 'INTEGRATION_POLL_CONTENT_LENGTH_INVALID' });

    const duplicateKeyClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [baseEndpoint],
      fetch: async () => rawResponse('{"source":"hexdns","source":"hexshield"}', {
        'content-type': 'application/json',
        'cache-control': 'no-store',
      }),
    });
    await expect(duplicateKeyClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 }))
      .rejects.toMatchObject({ code: 'INTEGRATION_POLL_JSON_AMBIGUOUS' });

    const forbiddenData = { keyLifecycle: { rawKeySeed: 'never-cross-this-boundary' } };
    const forbiddenClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [baseEndpoint],
      fetch: async () => jsonResponse(snapshot('hexdns', 7, forbiddenData, 'hexdns-signing-v1')),
    });
    await expect(forbiddenClient.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toThrow(/raw seeds/u);
  });

  it('sends a scoped bearer token and verifies an Ed25519 signature with the pinned source key', async () => {
    const keys = generateKeyPairSync('ed25519');
    const data = hexdnsProjection(8);
    const fixture = snapshot('hexdns', 8, data, 'hexdns-current');
    fixture.signature = {
      algorithm: 'Ed25519',
      keyId: 'hexdns-current',
      digestSha256: fixture.payloadDigestSha256,
      value: sign(null, Buffer.from(canonicalIntegrationPayload('hexdns', data)), keys.privateKey).toString('base64url'),
    };
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{
        source: 'hexdns',
        snapshotUrl: 'https://hexdns.integration.internal/api/v1/integrations/secure-transmission/snapshot',
        allowedSigningKeyIds: ['hexdns-current'],
        allowedAlgorithms: ['Ed25519'],
        bearerToken: 'test-token-not-logged',
        signingPublicKeys: { 'hexdns-current': keys.publicKey.export({ type: 'spki', format: 'pem' }).toString() },
        requireCryptographicSignature: true,
      }],
      fetch: async (_url, init) => {
        expect(init.headers.authorization).toBe('Bearer test-token-not-logged');
        return jsonResponse(fixture);
      },
    });
    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 7 })).resolves.toEqual(fixture);
    const originalValue = fixture.signature.value!;
    fixture.signature.value = `${originalValue.startsWith('A') ? 'B' : 'A'}${originalValue.slice(1)}`;
    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 7 })).rejects.toThrow(/cryptographic signature is invalid/u);
  });

  it('verifies the HexShield v2 full envelope and advances its signed global source generation', async () => {
    const keys = generateKeyPairSync('ed25519');
    let fixture = signedHexShieldV2(7, keys.privateKey);
    const requests: Array<{ url: string; requestId: string }> = [];
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{
        source: 'hexshield',
        schemaVersion: 2,
        snapshotUrl: 'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot',
        allowedSigningKeyIds: ['hexshield-current'],
        allowedAlgorithms: ['Ed25519'],
        signingPublicKeys: { 'hexshield-current': keys.publicKey.export({ type: 'spki', format: 'pem' }).toString() },
        requireCryptographicSignature: true,
      }],
      fetch: async (url, init) => {
        requests.push({ url, requestId: init.headers['x-request-id'] ?? '' });
        return jsonResponse(fixture);
      },
    });

    const first = await client.fetchSnapshot({ source: 'hexshield', afterGeneration: 6 });
    expect(first).toEqual(fixture);
    expect(first.sourceGeneration).toBe(7);
    expect(requests[0]?.url).toBe(
      'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot?after_generation=6&schema_version=2',
    );
    expect(requests[0]?.requestId).toMatch(/^[0-9a-f-]{36}$/u);

    const engine = new IntegrationAdapterEngine({ now: () => new Date(now), idFactory: sequenceIds('v2') });
    expect(engine.applySnapshot(first)).toMatchObject({ outcome: 'applied', highWaterGeneration: 7 });
    fixture = signedHexShieldV2(8, keys.privateKey, { certificateState: 'deployed' });
    const second = await client.fetchSnapshot({ source: 'hexshield', afterGeneration: 7 });
    expect(engine.applySnapshot(second)).toMatchObject({ outcome: 'applied', highWaterGeneration: 8 });
    expect((second.data.applications as JsonObject[])[0]).toMatchObject({
      applicationGeneration: 4,
      generation: 4,
    });
  });

  it.each([
    ['source generation', (snapshot: IntegrationSnapshotV2) => { snapshot.sourceGeneration += 1; }],
    ['observed time', (snapshot: IntegrationSnapshotV2) => {
      snapshot.observedAt = new Date(Date.parse(now) + 1_000).toISOString();
      snapshot.signature.signedAt = snapshot.observedAt;
    }],
    ['validity deadline', (snapshot: IntegrationSnapshotV2) => { snapshot.validUntil = new Date(Date.parse(now) + 30_000).toISOString(); }],
    ['projection scope', (snapshot: IntegrationSnapshotV2) => { snapshot.projectionScope.tenants = ['treasury']; }],
  ])('rejects HexShield v2 %s tampering after signing', async (_label, tamper) => {
    const keys = generateKeyPairSync('ed25519');
    const fixture = signedHexShieldV2(7, keys.privateKey);
    tamper(fixture);
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{
        source: 'hexshield',
        schemaVersion: 2,
        snapshotUrl: 'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot',
        allowedSigningKeyIds: ['hexshield-current'],
        allowedAlgorithms: ['Ed25519'],
        signingPublicKeys: { 'hexshield-current': keys.publicKey.export({ type: 'spki', format: 'pem' }).toString() },
        requireCryptographicSignature: true,
      }],
      fetch: async () => jsonResponse(fixture),
    });

    await expect(client.fetchSnapshot({ source: 'hexshield', afterGeneration: 6 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_SIGNATURE_INVALID',
    });
  });

  it('rejects a validly signed HexShield reader-scope change until its scope hash is re-commissioned', async () => {
    const keys = generateKeyPairSync('ed25519');
    const fixture = signedHexShieldV2(7, keys.privateKey);
    const approvedScopeHash = sha256(canonicalJson(fixture.projectionScope));
    fixture.projectionScope = {
      ...fixture.projectionScope,
      tenants: ['treasury'],
    };
    fixture.signature.value = sign(
      null,
      Buffer.from(canonicalSnapshotV2SignatureInput(fixture)),
      keys.privateKey,
    ).toString('base64url');
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{
        source: 'hexshield',
        schemaVersion: 2,
        snapshotUrl: 'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot',
        expectedProjectionScopeSha256: approvedScopeHash,
        allowedSigningKeyIds: ['hexshield-current'],
        allowedAlgorithms: ['Ed25519'],
        signingPublicKeys: { 'hexshield-current': keys.publicKey.export({ type: 'spki', format: 'pem' }).toString() },
        requireCryptographicSignature: true,
      }],
      fetch: async () => jsonResponse(fixture),
    });

    await expect(client.fetchSnapshot({ source: 'hexshield', afterGeneration: 6 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_PROJECTION_SCOPE_MISMATCH',
    });

    const approvedNextClient = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{
        source: 'hexshield',
        schemaVersion: 2,
        snapshotUrl: 'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot',
        expectedProjectionScopeSha256: approvedScopeHash,
        nextProjectionScopeSha256: sha256(canonicalJson(fixture.projectionScope)),
        allowedSigningKeyIds: ['hexshield-current'],
        allowedAlgorithms: ['Ed25519'],
        signingPublicKeys: { 'hexshield-current': keys.publicKey.export({ type: 'spki', format: 'pem' }).toString() },
        requireCryptographicSignature: true,
      }],
      fetch: async () => jsonResponse(fixture),
    });
    await expect(approvedNextClient.fetchSnapshot({ source: 'hexshield', afterGeneration: 6 }))
      .resolves.toEqual(fixture);
  });

  it('accepts HexDNS Ed25519 metadata that uses standard Base64 signature bytes', async () => {
    const keys = generateKeyPairSync('ed25519');
    const data = {
      ...hexdnsProjection(9),
      interoperabilityMarker: 'HexDNS escapes <, >, & and \u2028 in signed JSON',
    };
    const fixture = snapshot('hexdns', 9, data, 'hexdns-current');
    fixture.signature = {
      algorithm: 'Ed25519',
      keyId: 'hexdns-current',
      digestSha256: fixture.payloadDigestSha256,
      signature: sign(null, Buffer.from(canonicalIntegrationPayload('hexdns', data)), keys.privateKey).toString('base64'),
      publicKey: Buffer.from(keys.publicKey.export({ format: 'jwk' }).x!, 'base64url').toString('base64'),
      signedAt: now,
    };
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{
        source: 'hexdns',
        snapshotUrl: 'https://hexdns.integration.internal/api/v1/integrations/securetransmission/snapshot',
        allowedSigningKeyIds: ['hexdns-current'],
        allowedAlgorithms: ['Ed25519'],
        signingPublicKeys: { 'hexdns-current': keys.publicKey.export({ type: 'spki', format: 'pem' }).toString() },
        requireCryptographicSignature: true,
      }],
      fetch: async () => jsonResponse(fixture),
    });

    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 8 })).resolves.toEqual(fixture);
    const originalSignature = fixture.signature.signature!;
    fixture.signature.signature = `${originalSignature.startsWith('A') ? 'B' : 'A'}${originalSignature.slice(1)}`;
    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 8 })).rejects.toThrow(/cryptographic signature is invalid/u);
  });

  it('derives high-water only from signed payload data and rejects a replay hidden behind inflated envelope controls', async () => {
    const keys = generateKeyPairSync('ed25519');
    const data = hexdnsProjection(8);
    const fixture = snapshot('hexdns', 8, data, 'hexdns-current');
    fixture.signature = {
      algorithm: 'Ed25519',
      keyId: 'hexdns-current',
      digestSha256: fixture.payloadDigestSha256,
      value: sign(null, Buffer.from(canonicalIntegrationPayload('hexdns', data)), keys.privateKey).toString('base64url'),
    };
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{
        source: 'hexdns',
        snapshotUrl: 'https://hexdns.integration.internal/api/v1/integrations/securetransmission/snapshot',
        allowedSigningKeyIds: ['hexdns-current'],
        allowedAlgorithms: ['Ed25519'],
        signingPublicKeys: { 'hexdns-current': keys.publicKey.export({ type: 'spki', format: 'pem' }).toString() },
        requireCryptographicSignature: true,
      }],
      fetch: async () => jsonResponse(fixture),
    });

    fixture.sourceGeneration = 9_000;
    fixture.observedAt = new Date(Date.parse(now) + 30_000).toISOString();
    fixture.validUntil = new Date(Date.parse(now) + 60_000).toISOString();

    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 8 })).resolves.toMatchObject({
      sourceGeneration: 8,
      observedAt: now,
      validUntil: null,
    });
    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 9 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_STALE_SNAPSHOT',
    });
  });

  it('rejects stale, future-dated, and already-expired snapshot envelopes at receipt', async () => {
    const baseEndpoint = {
      source: 'hexdns' as const,
      snapshotUrl: 'https://hexdns.integration.internal/api/v1/integrations/securetransmission/snapshot',
      allowedSigningKeyIds: ['hexdns-signing-v1'],
    };
    let fixture = snapshot('hexdns', 1, hexdnsProjection(), 'hexdns-signing-v1');
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [baseEndpoint],
      fetch: async () => jsonResponse(fixture),
    });

    fixture = {
      ...fixture,
      observedAt: new Date(Date.parse(now) - (5 * 60 * 1000) - 1).toISOString(),
    };
    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_SNAPSHOT_TOO_OLD',
    });

    fixture = {
      ...fixture,
      observedAt: new Date(Date.parse(now) + 60_001).toISOString(),
      validUntil: null,
    };
    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_SNAPSHOT_FROM_FUTURE',
    });

    fixture = {
      ...fixture,
      observedAt: new Date(Date.parse(now) - 1000).toISOString(),
      validUntil: now,
    };
    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_SNAPSHOT_EXPIRED',
    });
  });

  it('fails closed on first v1 bootstrap unless the signed data matches an out-of-band digest anchor', async () => {
    const keys = generateKeyPairSync('ed25519');
    const data = hexdnsProjection(3);
    let fixture = snapshot('hexdns', 3, data, 'hexdns-current');
    fixture.signature = {
      algorithm: 'Ed25519',
      keyId: 'hexdns-current',
      digestSha256: fixture.payloadDigestSha256,
      value: sign(null, Buffer.from(canonicalIntegrationPayload('hexdns', data)), keys.privateKey).toString('base64url'),
    };
    const baseEndpoint = {
      source: 'hexdns' as const,
      snapshotUrl: 'https://hexdns.integration.internal/api/v1/integrations/securetransmission/snapshot',
      allowedSigningKeyIds: ['hexdns-current'],
      allowedAlgorithms: ['Ed25519'] as const,
      signingPublicKeys: { 'hexdns-current': keys.publicKey.export({ type: 'spki', format: 'pem' }).toString() },
      requireCryptographicSignature: true,
    };
    const fetch = async () => jsonResponse(fixture);

    const unanchored = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now), endpoints: [baseEndpoint], fetch,
    });
    await expect(unanchored.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_BOOTSTRAP_ANCHOR_REQUIRED',
    });

    const mismatched = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{ ...baseEndpoint, bootstrapPayloadDigestSha256: 'f'.repeat(64) }],
      fetch,
    });
    await expect(mismatched.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_BOOTSTRAP_ANCHOR_MISMATCH',
    });

    const anchored = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{ ...baseEndpoint, bootstrapPayloadDigestSha256: fixture.payloadDigestSha256.toUpperCase() }],
      fetch,
    });
    await expect(anchored.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).resolves.toMatchObject({
      sourceGeneration: 3,
      payloadDigestSha256: fixture.payloadDigestSha256,
    });

    const laterData = hexdnsProjection(4);
    fixture = snapshot('hexdns', 4, laterData, 'hexdns-current');
    fixture.signature = {
      algorithm: 'Ed25519',
      keyId: 'hexdns-current',
      digestSha256: fixture.payloadDigestSha256,
      value: sign(null, Buffer.from(canonicalIntegrationPayload('hexdns', laterData)), keys.privateKey).toString('base64url'),
    };
    await expect(anchored.fetchSnapshot({ source: 'hexdns', afterGeneration: 3 })).resolves.toMatchObject({
      sourceGeneration: 4,
      payloadDigestSha256: fixture.payloadDigestSha256,
    });
  });

  it('treats an empty signed projection as generation zero and rejects it after a nonzero high-water mark', async () => {
    const data: JsonObject = { records: [], resolverViews: [] };
    const fixture = snapshot('hexdns', 9_000, data, 'hexdns-signing-v1');
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{
        source: 'hexdns',
        snapshotUrl: 'https://hexdns.integration.internal/api/v1/integrations/securetransmission/snapshot',
        allowedSigningKeyIds: ['hexdns-signing-v1'],
        bootstrapPayloadDigestSha256: fixture.payloadDigestSha256,
      }],
      fetch: async () => jsonResponse(fixture),
    });

    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 0 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_BOOTSTRAP_PROJECTION_EMPTY',
    });
    await expect(client.fetchSnapshot({ source: 'hexdns', afterGeneration: 7 })).rejects.toMatchObject({
      code: 'INTEGRATION_POLL_STALE_SNAPSHOT',
    });
  });

  it('runs a fenced polling cycle and applies snapshots through the adapter engine', async () => {
    const engine = new IntegrationAdapterEngine({
      now: () => new Date(now),
      idFactory: sequenceIds('integration'),
    });
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [
        {
          source: 'hexshield',
          snapshotUrl: 'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot',
          allowedSigningKeyIds: ['hexshield-signing-v1'],
          bootstrapPayloadDigestSha256: sha256(canonicalIntegrationPayload('hexshield', hexshieldProjection(1))),
        },
        {
          source: 'hexdns',
          snapshotUrl: 'https://hexdns.integration.internal/api/v1/integrations/securetransmission/snapshot',
          allowedSigningKeyIds: ['hexdns-signing-v1'],
          bootstrapPayloadDigestSha256: sha256(canonicalIntegrationPayload('hexdns', hexdnsProjection())),
        },
      ],
      fetch: async (url) => {
        if (url.startsWith('https://hexshield.')) return jsonResponse(snapshot('hexshield', 1, hexshieldProjection(1), 'hexshield-signing-v1'));
        if (url.startsWith('https://hexdns.')) return jsonResponse(snapshot('hexdns', 1, hexdnsProjection(), 'hexdns-signing-v1'));
        throw new Error('unexpected URL');
      },
    });
    const worker = new IntegrationPollingWorker({
      engine,
      client,
      workerId: 'adapter-worker-a',
      fenceTtlMs: 30_000,
      clock: () => Date.parse(now),
      leaseTokenFactory: sequenceIds('lease'),
    });

    const results = await worker.pollAll(['hexshield', 'hexdns']);

    expect(results).toEqual([
      {
        source: 'hexshield',
        outcome: 'applied',
        highWaterGeneration: 1,
        gapDetected: false,
        outboxMessageId: 'integration-1',
        errorCode: null,
      },
      {
        source: 'hexdns',
        outcome: 'applied',
        highWaterGeneration: 1,
        gapDetected: false,
        outboxMessageId: 'integration-2',
        errorCode: null,
      },
    ]);
    expect(engine.snapshot().snapshots.map((item) => item.source).sort()).toEqual(['hexdns', 'hexshield']);

    const repeated = await worker.pollSource('hexdns');
    expect(repeated).toEqual({
      source: 'hexdns',
      outcome: 'unchanged',
      highWaterGeneration: 1,
      gapDetected: false,
      outboxMessageId: null,
      errorCode: null,
    });
    expect(engine.snapshot().outbox).toHaveLength(2);
  });

  it('returns a bounded failure result without applying unsafe polling output', async () => {
    const engine = new IntegrationAdapterEngine({
      now: () => new Date(now),
      idFactory: sequenceIds('integration'),
    });
    const client = new IntegrationHttpSnapshotPollClient({
      clock: () => Date.parse(now),
      endpoints: [{
        source: 'hexshield',
        snapshotUrl: 'https://hexshield.integration.internal/api/v1/integrations/secure-transmission/snapshot',
        allowedSigningKeyIds: ['hexshield-signing-v1'],
      }],
      fetch: async () => jsonResponse(snapshot('hexshield', 1, hexshieldProjection(), 'untrusted-key')),
    });
    const worker = new IntegrationPollingWorker({
      engine,
      client,
      workerId: 'adapter-worker-a',
      fenceTtlMs: 30_000,
      clock: () => Date.parse(now),
      leaseTokenFactory: sequenceIds('lease'),
    });

    const result = await worker.pollSource('hexshield');

    expect(result).toMatchObject({
      source: 'hexshield',
      outcome: 'failed',
      highWaterGeneration: null,
      outboxMessageId: null,
      errorCode: 'INTEGRATION_POLL_SIGNING_KEY_UNTRUSTED',
    });
    expect(engine.snapshot().snapshots).toHaveLength(0);
  });
});

function snapshot(
  source: IntegrationAdapterSource,
  sourceGeneration: number,
  data: JsonObject,
  signingKeyId: string,
): IntegrationSnapshotV1 {
  const payloadDigestSha256 = sha256(canonicalIntegrationPayload(source, data));
  return {
    source,
    schemaVersion: 1,
    sourceGeneration,
    observedAt: now,
    validUntil: null,
    payloadDigestSha256,
    signature: {
      algorithm: 'external',
      keyId: signingKeyId,
      digestSha256: payloadDigestSha256,
    },
    data,
  };
}

function signedHexShieldV2(
  sourceGeneration: number,
  privateKey: ReturnType<typeof generateKeyPairSync>['privateKey'],
  marker: { certificateState?: string } = {},
): IntegrationSnapshotV2 {
  const result = structuredClone(hexShieldV2ContractFixture);
  const applicationId = result.projectionScope.applicationIds[0]!;
  const application = (result.data.applications as JsonObject[])[0]!;
  const certificate = application.certificate as JsonObject;
  certificate.state = marker.certificateState ?? 'issued';
  const data = result.data;
  const payloadDigestSha256 = sha256(canonicalIntegrationPayload('hexshield', data));
  Object.assign(result, {
    sourceGeneration,
    observedAt: now,
    validUntil: new Date(Date.parse(now) + 60_000).toISOString(),
    payloadDigestSha256,
    data,
  });
  result.projectionScope = {
    ...result.projectionScope,
    applicationIds: [applicationId],
  };
  result.signature = {
    algorithm: 'Ed25519',
    keyId: 'hexshield-current',
    digestSha256: payloadDigestSha256,
    value: '',
    signedAt: now,
  };
  result.signature.value = sign(
    null,
    Buffer.from(canonicalSnapshotV2SignatureInput(result)),
    privateKey,
  ).toString('base64url');
  return result;
}

function hexshieldProjection(generation = 42): JsonObject {
  return {
    applications: [
      {
        id: 'finance-portal',
        generation,
        fqdn: 'finance.campus.internal',
        vip: '10.60.10.20',
        listenerProtocol: 'tcp',
        listenerPort: 443,
        state: 'active',
        proxyIdentity: 'spiffe://campus.internal/hexshield/proxy/finance-portal',
        certificateFingerprint: 'SHA256:REDACTED',
        backends: [
          {
            host: '10.70.20.11',
            port: 8443,
            protocol: 'https',
          },
        ],
      },
    ],
  };
}

function hexdnsProjection(sourceGeneration = 1): JsonObject {
  return {
    records: [
      {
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
      },
    ],
    resolverViews: [
      {
        view: 'campus-internal',
        udp53: true,
        tcp53: true,
      },
    ],
  };
}

function jsonResponse(value: unknown): IntegrationFetchResponse {
  return rawResponse(JSON.stringify(value), {
    'content-type': 'application/json',
    'cache-control': 'no-store',
  });
}

function rawResponse(
  body: string,
  headers: Record<string, string>,
  status = 200,
  ok = status >= 200 && status < 300,
): IntegrationFetchResponse {
  const bytes = Buffer.from(body, 'utf8');
  return {
    ok,
    status,
    headers: {
      get(name: string): string | null {
        return headers[name.toLowerCase()] ?? null;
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

const failingFetch: IntegrationFetch = async () => {
  throw new Error('fetch must not be called');
};

function sequenceIds(prefix: string): () => string {
  let sequence = 0;
  return () => {
    sequence += 1;
    return `${prefix}-${sequence}`;
  };
}
