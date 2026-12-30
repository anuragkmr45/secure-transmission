import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256 } from '../src/audit/canonical.js';
import {
  assertSnapshotNotStale,
  IntegrationAdapterEngine,
  validateIntegrationEventV1,
  validateIntegrationSnapshotV1,
  type IntegrationEventV1,
  type IntegrationSnapshotV1,
} from '../src/domain/integration-adapter.js';
import type { IntegrationSourceStatus, JsonObject } from '../src/types.js';

const now = '2026-07-27T00:00:00.000Z';

function digest(data: JsonObject): string {
  return sha256(canonicalJson(data));
}

function signature(data: JsonObject) {
  return {
    algorithm: 'external' as const,
    keyId: 'hexshield-signing-v1',
    digestSha256: digest(data),
  };
}

function event(overrides: Partial<IntegrationEventV1> = {}): IntegrationEventV1 {
  const data = (overrides.data ?? {
    fqdn: 'finance.campus.internal',
    vip: '10.60.10.20',
    listenerPort: 443,
    certificateFingerprint: 'SHA256:REDACTED',
  }) as JsonObject;
  return {
    eventId: '2b1d55e8-6ad3-4a1c-8ce3-9b2aa5a4f4c1',
    source: 'hexshield',
    type: 'application.activated',
    schemaVersion: 1,
    aggregateId: 'finance-portal',
    aggregateVersion: 42,
    generation: 42,
    correlationId: 'CHG-2026-0042',
    changeId: null,
    eventAt: now,
    validFrom: now,
    validUntil: null,
    payloadDigestSha256: digest(data),
    signature: signature(data),
    data,
    ...overrides,
  };
}

function snapshot(overrides: Partial<IntegrationSnapshotV1> = {}): IntegrationSnapshotV1 {
  const data = (overrides.data ?? {
    applications: [
      { id: 'finance-portal', generation: 42, state: 'active' },
    ],
  }) as JsonObject;
  return {
    source: 'hexshield',
    schemaVersion: 1,
    sourceGeneration: 42,
    observedAt: now,
    validUntil: null,
    payloadDigestSha256: digest(data),
    signature: signature(data),
    data,
    ...overrides,
  };
}

describe('integration adapter core', () => {
  it('accepts an event transactionally, updates high-water, and queues outbox', () => {
    const adapter = new IntegrationAdapterEngine({
      now: () => new Date(now),
      idFactory: sequenceIds('outbox'),
    });

    const result = adapter.receiveEvent(event());

    expect(result).toEqual({ outcome: 'accepted', highWaterGeneration: 42, outboxMessageId: 'outbox-1' });
    const state = adapter.snapshot();
    expect(state.inbox).toHaveLength(1);
    expect(state.statuses[0]).toMatchObject({
      source: 'hexshield',
      status: 'healthy',
      highWaterGeneration: 42,
      lastEventId: '2b1d55e8-6ad3-4a1c-8ce3-9b2aa5a4f4c1',
    });
    expect(state.outbox[0]).toMatchObject({
      id: 'outbox-1',
      kind: 'integration.event.accepted',
      status: 'pending',
      attempts: 0,
    });
  });

  it('returns duplicate for exact idempotent replay and rejects event ID reuse with different content', () => {
    const adapter = new IntegrationAdapterEngine({ now: () => new Date(now), idFactory: sequenceIds('msg') });
    expect(adapter.receiveEvent(event()).outcome).toBe('accepted');
    expect(adapter.receiveEvent(event()).outcome).toBe('duplicate');
    expect(adapter.snapshot().outbox).toHaveLength(1);

    expect(() => adapter.receiveEvent(event({
      data: {
        fqdn: 'finance.campus.internal',
        vip: '10.60.10.21',
        listenerPort: 443,
      },
      payloadDigestSha256: digest({
        fqdn: 'finance.campus.internal',
        vip: '10.60.10.21',
        listenerPort: 443,
      }),
      signature: signature({
        fqdn: 'finance.campus.internal',
        vip: '10.60.10.21',
        listenerPort: 443,
      }),
    }))).toThrow(/reused with different content/u);
  });

  it('rejects stale event generations and does not mutate partial state', () => {
    const adapter = new IntegrationAdapterEngine({ now: () => new Date(now), idFactory: sequenceIds('msg') });
    adapter.receiveEvent(event({ generation: 42 }));
    expect(() => adapter.receiveEvent(event({
      eventId: '39a3e68d-6ae5-43f7-8b5e-a2f4591c6b10',
      generation: 41,
      aggregateVersion: 41,
    }))).toThrow(/high-water/u);
    expect(adapter.snapshot().inbox).toHaveLength(1);
    expect(adapter.snapshot().outbox).toHaveLength(1);
  });

  it('rejects raw seed, token, private-key, password, PFX and entropy material before inbox writes', () => {
    const adapter = new IntegrationAdapterEngine({ now: () => new Date(now), idFactory: sequenceIds('msg') });
    expect(() => adapter.receiveEvent(event({
      data: {
        keyLifecycle: {
          rawKeySeed: 'never-cross-boundary',
        },
      },
      payloadDigestSha256: digest({ keyLifecycle: { rawKeySeed: 'never-cross-boundary' } }),
      signature: signature({ keyLifecycle: { rawKeySeed: 'never-cross-boundary' } }),
    }))).toThrow(/raw seeds/u);
    expect(adapter.snapshot().inbox).toHaveLength(0);
    expect(adapter.snapshot().outbox).toHaveLength(0);
  });

  it('accepts only metadata-only HexDNS key lifecycle readiness events', () => {
    const data = {
      contractVersion: 1,
      provider: 'hexdns',
      custody: 'external-provider',
      exportable: false,
      keyId: 'hexdns-tunnel-assertion-2026-08',
      predecessorKeyId: 'hexdns-tunnel-assertion-2026-07',
      rotationId: 'rotation-2026-08-tunnel-assertion',
      purpose: 'tunnel-assertion-signing',
      algorithm: 'Ed25519',
      state: 'staged',
      publicKeyFingerprintSha256: 'a'.repeat(64),
      notBefore: '2026-08-08T00:00:00.000Z',
      notAfter: '2026-11-08T00:00:00.000Z',
      reasonCode: 'scheduled-rotation',
    } satisfies JsonObject;
    const valid = event({
      source: 'hexdns',
      type: 'key.lifecycle',
      aggregateId: 'hexdns-tunnel-assertion-2026-08',
      data,
      payloadDigestSha256: digest(data),
      signature: signature(data),
    });
    expect(() => validateIntegrationEventV1(valid)).not.toThrow();

    const wrongSource: IntegrationEventV1 = { ...valid, source: 'hexshield' };
    expect(() => validateIntegrationEventV1(wrongSource)).toThrow(/HexDNS authority/u);

    const exportable = { ...data, exportable: true } satisfies JsonObject;
    expect(() => validateIntegrationEventV1(event({
      source: 'hexdns',
      type: 'key.lifecycle',
      data: exportable,
      payloadDigestSha256: digest(exportable),
      signature: signature(exportable),
    }))).toThrow(/incomplete or invalid/u);
  });

  it('validates canonical payload digests for events and snapshots', () => {
    expect(() => validateIntegrationEventV1(event({ payloadDigestSha256: '0'.repeat(64) }))).toThrow(/digest does not match/u);
    expect(() => validateIntegrationSnapshotV1(snapshot({ payloadDigestSha256: '0'.repeat(64) }))).toThrow(/digest does not match/u);
  });

  it('applies snapshots, detects source generation gaps, and records dead letters', () => {
    const adapter = new IntegrationAdapterEngine({
      now: () => new Date(now),
      idFactory: sequenceIds('integration'),
    });
    adapter.receiveEvent(event({ generation: 42 }));

    const result = adapter.applySnapshot(snapshot({ sourceGeneration: 45 }));

    expect(result).toMatchObject({ outcome: 'applied', highWaterGeneration: 45, gapDetected: true });
    const state = adapter.snapshot();
    expect(state.snapshots).toHaveLength(1);
    expect(state.deadLetters[0]).toMatchObject({
      referenceType: 'snapshot',
      generation: 45,
      errorCode: 'integration_generation_gap',
    });
    expect(state.statuses[0]).toMatchObject({
      status: 'degraded',
      highWaterGeneration: 45,
      deadLetterCount: 1,
      lastErrorCode: 'integration_generation_gap',
    });
  });

  it('treats an exact snapshot replay as unchanged and rejects generation reuse with different data', () => {
    const adapter = new IntegrationAdapterEngine({
      now: () => new Date(now),
      idFactory: sequenceIds('snapshot'),
    });
    const original = snapshot({ sourceGeneration: 1 });

    expect(adapter.applySnapshot(original).outcome).toBe('applied');
    expect(adapter.applySnapshot(original)).toEqual({
      outcome: 'unchanged',
      highWaterGeneration: 1,
      gapDetected: false,
      outboxMessageId: null,
    });
    expect(adapter.snapshot().outbox).toHaveLength(1);

    const changedData = { applications: [{ id: 'different', state: 'active' }] };
    expect(() => adapter.applySnapshot(snapshot({
      sourceGeneration: 1,
      data: changedData,
      payloadDigestSha256: digest(changedData),
      signature: signature(changedData),
    }))).toThrow(/generation was reused with different content/u);
    expect(adapter.snapshot().outbox).toHaveLength(1);
  });

  it('requires a current source fence before polling a snapshot connector', async () => {
    const adapter = new IntegrationAdapterEngine({
      now: () => new Date(now),
      idFactory: sequenceIds('poll'),
    });
    await expect(adapter.pollSnapshot({
      source: 'hexshield',
      workerId: 'worker-a',
      leaseToken: 'lease-a',
      nowMs: Date.parse(now),
      client: { fetchSnapshot: async () => snapshot() },
    })).rejects.toThrow(/fence/u);

    adapter.acquireFence({
      source: 'hexshield',
      workerId: 'worker-a',
      leaseToken: 'lease-a',
      nowMs: Date.parse(now),
      ttlMs: 30_000,
    });
    const result = await adapter.pollSnapshot({
      source: 'hexshield',
      workerId: 'worker-a',
      leaseToken: 'lease-a',
      nowMs: Date.parse(now),
      client: {
        fetchSnapshot: async (input) => {
          expect(input).toEqual({ source: 'hexshield', afterGeneration: 0 });
          return snapshot({ sourceGeneration: 1 });
        },
      },
    });
    expect(result.highWaterGeneration).toBe(1);
  });

  it('prevents concurrent workers from taking the same source fence', () => {
    const adapter = new IntegrationAdapterEngine({ idFactory: sequenceIds('fence') });
    adapter.acquireFence({
      source: 'hexdns',
      workerId: 'worker-a',
      leaseToken: 'lease-a',
      nowMs: 1000,
      ttlMs: 30_000,
    });
    expect(() => adapter.acquireFence({
      source: 'hexdns',
      workerId: 'worker-b',
      leaseToken: 'lease-b',
      nowMs: 2000,
      ttlMs: 30_000,
    })).toThrow(/fenced by another worker/u);
    expect(() => adapter.acquireFence({
      source: 'hexdns',
      workerId: 'worker-b',
      leaseToken: 'lease-b',
      nowMs: 40_000,
      ttlMs: 30_000,
    })).not.toThrow();
  });

  it('applies bounded retries and dead-letters exhausted outbox messages', () => {
    const adapter = new IntegrationAdapterEngine({
      now: () => new Date(now),
      idFactory: sequenceIds('retry'),
    });
    const accepted = adapter.receiveEvent(event());
    for (let attempt = 1; attempt <= 4; attempt += 1) {
      const failed = adapter.recordOutboxFailure({
        messageId: accepted.outboxMessageId!,
        errorCode: 'hexshield_unavailable',
        nowMs: Date.parse(now) + attempt,
      });
      expect(failed.status).toBe('pending');
      expect(failed.attempts).toBe(attempt);
    }
    const terminal = adapter.recordOutboxFailure({
      messageId: accepted.outboxMessageId!,
      errorCode: 'hexshield_unavailable',
      nowMs: Date.parse(now) + 10,
    });
    expect(terminal.status).toBe('dead_letter');
    expect(adapter.snapshot().deadLetters[0]).toMatchObject({
      referenceType: 'outbox',
      errorCode: 'hexshield_unavailable',
    });
  });

  it('exposes stale snapshot guard for the HTTP route boundary', () => {
    const status: IntegrationSourceStatus = {
      source: 'hexshield',
      status: 'healthy',
      highWaterGeneration: 42,
      lastEventId: '2b1d55e8-6ad3-4a1c-8ce3-9b2aa5a4f4c1',
      lastEventAt: now,
      lastSnapshotGeneration: null,
      lastSnapshotAt: null,
      deadLetterCount: 0,
      lastErrorCode: null,
      updatedAt: now,
    };
    expect(() => assertSnapshotNotStale(status, { sourceGeneration: 41 })).toThrow(/older than/u);
    expect(() => assertSnapshotNotStale(status, { sourceGeneration: 42 })).not.toThrow();
  });
});

function sequenceIds(prefix: string): () => string {
  let sequence = 0;
  return () => {
    sequence += 1;
    return `${prefix}-${sequence}`;
  };
}
