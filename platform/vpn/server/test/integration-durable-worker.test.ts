import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256 } from '../src/audit/canonical.js';
import { DomainError } from '../src/errors.js';
import type {
  IntegrationAdapterSource,
  IntegrationEventV1,
  IntegrationFenceLease,
  IntegrationInboxStatus,
  IntegrationOutboxMessage,
  IntegrationSnapshotPollClient,
  IntegrationSnapshotV1,
  IntegrationSnapshotV2,
} from '../src/domain/integration-adapter.js';
import {
  DurableIntegrationPollingWorker,
  PostgresIntegrationAdapterRepository,
  type DurableIntegrationRepository,
  type IntegrationPool,
  type IntegrationTransactionClient,
} from '../src/domain/integration-durable-worker.js';
import type { IntegrationSourceStatus, JsonObject } from '../src/types.js';

const now = '2026-07-27T00:00:00.000Z';

describe('durable integration polling worker', () => {
  it('acquires a durable fence, polls after current high-water, and applies through the repository', async () => {
    const repository = new FakeDurableRepository(status('hexshield', 41));
    const client: IntegrationSnapshotPollClient = {
      async fetchSnapshot(input) {
        expect(input).toEqual({ source: 'hexshield', afterGeneration: 41 });
        return snapshot('hexshield', 42, {
          applications: [{ id: 'finance-portal', state: 'active' }],
        });
      },
    };
    let leaseSequence = 0;
    const worker = new DurableIntegrationPollingWorker({
      repository,
      client,
      workerId: 'integration-worker-a',
      fenceTtlMs: 30_000,
      clock: () => Date.parse(now),
      leaseTokenFactory: () => `lease-token-${++leaseSequence}`,
    });

    const result = await worker.pollSource('hexshield');

    expect(result).toEqual({
      source: 'hexshield',
      outcome: 'applied',
      highWaterGeneration: 42,
      gapDetected: false,
      outboxMessageId: 'outbox-1',
      errorCode: null,
    });
    expect(repository.calls).toEqual([
      'acquireFence:hexshield:integration-worker-a:lease-token-1',
      'getSourceStatus:hexshield',
      'applySnapshotWithFence:hexshield:42:lease-token-1',
    ]);

    await worker.pollSource('hexshield');
    expect(repository.calls.slice(3)).toEqual([
      'acquireFence:hexshield:integration-worker-a:lease-token-1',
      'getSourceStatus:hexshield',
      'applySnapshotWithFence:hexshield:42:lease-token-1',
    ]);
  });

  it('returns bounded failure without fetching when the source fence is held elsewhere', async () => {
    const repository = new FakeDurableRepository(status('hexdns', 7), true);
    const worker = new DurableIntegrationPollingWorker({
      repository,
      client: {
        async fetchSnapshot() {
          throw new Error('fetch must not run without a fence');
        },
      },
      workerId: 'integration-worker-a',
      fenceTtlMs: 30_000,
      clock: () => Date.parse(now),
      leaseTokenFactory: () => 'lease-token-a',
    });

    const result = await worker.pollSource('hexdns');

    expect(result).toMatchObject({
      source: 'hexdns',
      outcome: 'failed',
      highWaterGeneration: null,
      errorCode: 'INTEGRATION_FENCE_HELD',
    });
    expect(repository.calls).toEqual(['acquireFence:hexdns:integration-worker-a:lease-token-a']);
  });

  it('persists owner polling failures as degraded source health', async () => {
    const repository = new FakeDurableRepository(status('hexdns', 7));
    const worker = new DurableIntegrationPollingWorker({
      repository,
      client: {
        async fetchSnapshot() {
          throw new DomainError('INTEGRATION_POLL_FETCH_FAILED', 'HexDNS is unavailable', 502);
        },
      },
      workerId: 'integration-worker-a',
      fenceTtlMs: 30_000,
      clock: () => Date.parse(now),
      leaseTokenFactory: () => 'lease-token-a',
    });

    await expect(worker.pollSource('hexdns')).resolves.toMatchObject({
      outcome: 'failed',
      errorCode: 'INTEGRATION_POLL_FETCH_FAILED',
    });
    expect(repository.calls).toContain('recordSourceFailure:hexdns:integration_poll_fetch_failed');
  });

  it('validates snapshots before opening a Postgres transaction', async () => {
    const pool: IntegrationPool = {
      async query() {
        throw new Error('query must not run for invalid input');
      },
      async connect() {
        throw new Error('transaction must not open for invalid input');
      },
    };
    const repository = new PostgresIntegrationAdapterRepository({ pool });
    const forbidden = snapshot('hexshield', 1, {
      keyLifecycle: { rawKeySeed: 'MUST_BE_REJECTED' },
    });

    await expect(repository.applySnapshotWithFence({
      source: 'hexshield',
      workerId: 'integration-worker-a',
      leaseToken: 'lease-token-a',
      nowMs: Date.parse(now),
      snapshot: forbidden,
    })).rejects.toThrow(/raw seeds/u);
  });

  it('refreshes a verified unchanged envelope so continuously polled authority does not expire', async () => {
    const fixture = await hexShieldV2Fixture();
    const refreshed = {
      ...fixture,
      observedAt: '2026-08-09T12:00:30.000Z',
      validUntil: '2026-08-09T12:05:30.000Z',
      signature: {
        ...fixture.signature,
        signedAt: '2026-08-09T12:00:30.000Z',
      },
    } satisfies IntegrationSnapshotV2;
    const pool = new UnchangedSnapshotPool(existingSnapshot(fixture));
    const repository = new PostgresIntegrationAdapterRepository({ pool });

    await expect(repository.applySnapshotWithFence({
      source: 'hexshield',
      workerId: 'integration-worker-a',
      leaseToken: 'lease-token-a',
      nowMs: Date.parse(refreshed.observedAt),
      snapshot: refreshed,
    })).resolves.toMatchObject({ outcome: 'unchanged', highWaterGeneration: fixture.sourceGeneration });

    const refresh = pool.queries.find((query) => query.text.includes('UPDATE integration_snapshots'));
    expect(refresh?.values?.slice(0, 4)).toEqual([
      'hexshield',
      refreshed.observedAt,
      refreshed.validUntil,
      refreshed.signature,
    ]);
    expect(pool.queries.some((query) => query.text.includes('INSERT INTO integration_source_status'))).toBe(true);
  });

  it('preserves a generation-gap alert while refreshing an unchanged verified envelope', async () => {
    const fixture = await hexShieldV2Fixture();
    const pool = new UnchangedSnapshotPool(existingSnapshot(fixture), 'integration_generation_gap');
    const repository = new PostgresIntegrationAdapterRepository({ pool });

    await repository.applySnapshotWithFence({
      source: 'hexshield',
      workerId: 'integration-worker-a',
      leaseToken: 'lease-token-a',
      nowMs: Date.parse(fixture.observedAt),
      snapshot: fixture,
    });

    const statusWrite = pool.queries.find((query) => query.text.includes('INSERT INTO integration_source_status'));
    expect(statusWrite?.values?.[1]).toBe('degraded');
    expect(statusWrite?.values?.[8]).toBe('integration_generation_gap');
  });

  it('rejects scope, schema, and envelope-time rollback at an unchanged generation', async () => {
    const fixture = await hexShieldV2Fixture();
    const changedScope = {
      ...fixture,
      projectionScope: {
        ...fixture.projectionScope,
        applicationIds: [
          fixture.projectionScope.applicationIds[0]!,
          '22222222-2222-4222-8222-222222222222',
        ],
      },
    } satisfies IntegrationSnapshotV2;
    await expect(applyAgainstExisting(fixture, changedScope)).rejects.toMatchObject({
      code: 'INTEGRATION_GENERATION_CONFLICT',
    });

    const schemaMismatchPool = new UnchangedSnapshotPool({ ...existingSnapshot(fixture), schemaVersion: 1 });
    await expect(new PostgresIntegrationAdapterRepository({ pool: schemaMismatchPool }).applySnapshotWithFence({
      source: 'hexshield',
      workerId: 'integration-worker-a',
      leaseToken: 'lease-token-a',
      nowMs: Date.parse(fixture.observedAt),
      snapshot: fixture,
    })).rejects.toMatchObject({ code: 'INTEGRATION_GENERATION_CONFLICT' });

    const rolledBack = {
      ...fixture,
      observedAt: '2026-08-09T11:59:59.000Z',
      validUntil: '2026-08-09T12:04:59.000Z',
      signature: {
        ...fixture.signature,
        signedAt: '2026-08-09T11:59:59.000Z',
      },
    } satisfies IntegrationSnapshotV2;
    await expect(applyAgainstExisting(fixture, rolledBack)).rejects.toMatchObject({
      code: 'INTEGRATION_SNAPSHOT_ENVELOPE_ROLLBACK',
    });
  });

  it('source-locks Postgres transactional inbox/outbox/fence/dead-letter semantics', async () => {
    const source = await readFile(resolve('src', 'domain', 'integration-durable-worker.ts'), 'utf8');

    expect(source).toMatch(/BEGIN/u);
    expect(source).toMatch(/COMMIT/u);
    expect(source).toMatch(/ROLLBACK/u);
    expect(source).toMatch(/integration_fences/u);
    expect(source).toMatch(/expires_at > to_timestamp/u);
    expect(source).toMatch(/integration_inbox/u);
    expect(source).toMatch(/integration_outbox/u);
    expect(source).toMatch(/FOR UPDATE SKIP LOCKED/u);
    expect(source).toMatch(/integration_dead_letters/u);
    expect(source).toMatch(/integration_source_status/u);
    expect(source).toMatch(/INTEGRATION_STALE_GENERATION/u);
    expect(source).toMatch(/INTEGRATION_IDEMPOTENCY_CONFLICT/u);
    expect(source).toMatch(/integration_generation_gap/u);
  });
});

class FakeDurableRepository implements DurableIntegrationRepository {
  readonly calls: string[] = [];

  constructor(
    private readonly sourceStatus: IntegrationSourceStatus,
    private readonly fenceHeld = false,
  ) {}

  async getSourceStatus(source: IntegrationAdapterSource): Promise<IntegrationSourceStatus> {
    this.calls.push(`getSourceStatus:${source}`);
    return { ...this.sourceStatus };
  }

  async recordSourceFailure(input: { source: IntegrationAdapterSource; errorCode: string }): Promise<void> {
    this.calls.push(`recordSourceFailure:${input.source}:${input.errorCode}`);
  }

  async acquireFence(input: {
    source: IntegrationAdapterSource;
    workerId: string;
    leaseToken: string;
    nowMs: number;
    ttlMs: number;
  }): Promise<IntegrationFenceLease> {
    this.calls.push(`acquireFence:${input.source}:${input.workerId}:${input.leaseToken}`);
    if (this.fenceHeld) {
      throw new DomainError('INTEGRATION_FENCE_HELD', 'Integration source is currently fenced', 409);
    }
    return {
      source: input.source,
      workerId: input.workerId,
      leaseToken: input.leaseToken,
      expiresAtMs: input.nowMs + input.ttlMs,
    };
  }

  async receiveEvent(_input: IntegrationEventV1): Promise<{
    outcome: IntegrationInboxStatus;
    highWaterGeneration: number;
    outboxMessageId: string | null;
  }> {
    throw new Error('not used by this test');
  }

  async applySnapshotWithFence(input: {
    source: IntegrationAdapterSource;
    workerId: string;
    leaseToken: string;
    nowMs: number;
    snapshot: IntegrationSnapshotV1;
  }): Promise<{
    outcome: 'applied' | 'unchanged';
    highWaterGeneration: number;
    gapDetected: boolean;
    outboxMessageId: string | null;
  }> {
    this.calls.push(`applySnapshotWithFence:${input.source}:${input.snapshot.sourceGeneration}:${input.leaseToken}`);
    return {
      outcome: 'applied',
      highWaterGeneration: input.snapshot.sourceGeneration,
      gapDetected: input.snapshot.sourceGeneration > this.sourceStatus.highWaterGeneration + 1,
      outboxMessageId: 'outbox-1',
    };
  }

  async claimDueOutbox(): Promise<IntegrationOutboxMessage[]> {
    return [];
  }

  async markOutboxDelivered(_messageId: string): Promise<IntegrationOutboxMessage> {
    throw new Error('not used by this test');
  }

  async recordOutboxFailure(): Promise<IntegrationOutboxMessage> {
    throw new Error('not used by this test');
  }
}

interface ExistingSnapshotRow {
  source: 'hexshield';
  schemaVersion: number;
  sourceGeneration: number;
  observedAt: string;
  payloadDigestSha256: string;
  projectionScope: JsonObject;
}

class UnchangedSnapshotPool implements IntegrationPool {
  readonly queries: Array<{ text: string; values?: readonly unknown[] }> = [];

  constructor(
    private readonly existing: ExistingSnapshotRow,
    private readonly lastErrorCode: string | null = null,
  ) {}

  async connect(): Promise<IntegrationTransactionClient> {
    return {
      query: this.query.bind(this),
      release() {},
    };
  }

  async query<Row = Record<string, unknown>>(
    text: string,
    values?: readonly unknown[],
  ): Promise<{ rows: Row[]; rowCount: number | null }> {
    this.queries.push({ text, ...(values ? { values } : {}) });
    if (text.includes('FROM integration_fences')) return queryResult<Row>([{ ok: 1 }]);
    if (text.includes('SELECT * FROM integration_source_status')) {
      return queryResult<Row>([{
        source: this.existing.source,
        status: this.lastErrorCode === 'integration_generation_gap' ? 'degraded' : 'healthy',
        high_water_generation: this.existing.sourceGeneration,
        last_event_id: null,
        last_event_at: null,
        last_snapshot_generation: this.existing.sourceGeneration,
        last_snapshot_at: this.existing.observedAt,
        dead_letter_count: this.lastErrorCode ? 1 : 0,
        last_error_code: this.lastErrorCode,
        updated_at: this.existing.observedAt,
      }]);
    }
    if (text.includes('SELECT schema_version,source_generation,observed_at')) {
      return queryResult<Row>([{
        schema_version: this.existing.schemaVersion,
        source_generation: this.existing.sourceGeneration,
        observed_at: this.existing.observedAt,
        payload_digest_sha256: this.existing.payloadDigestSha256,
        projection_scope: this.existing.projectionScope,
      }]);
    }
    return { rows: [], rowCount: null };
  }
}

function queryResult<Row>(rows: unknown[]): { rows: Row[]; rowCount: number } {
  return { rows: rows as Row[], rowCount: rows.length };
}

async function hexShieldV2Fixture(): Promise<IntegrationSnapshotV2> {
  return JSON.parse(await readFile(
    resolve('contracts', 'integrations', 'fixtures', 'hexshield-snapshot.v2.json'),
    'utf8',
  )) as IntegrationSnapshotV2;
}

function existingSnapshot(snapshotValue: IntegrationSnapshotV2): ExistingSnapshotRow {
  return {
    source: 'hexshield',
    schemaVersion: snapshotValue.schemaVersion,
    sourceGeneration: snapshotValue.sourceGeneration,
    observedAt: snapshotValue.observedAt,
    payloadDigestSha256: snapshotValue.payloadDigestSha256,
    projectionScope: snapshotValue.projectionScope,
  };
}

async function applyAgainstExisting(
  existing: IntegrationSnapshotV2,
  input: IntegrationSnapshotV2,
) {
  const repository = new PostgresIntegrationAdapterRepository({
    pool: new UnchangedSnapshotPool(existingSnapshot(existing)),
  });
  return repository.applySnapshotWithFence({
    source: 'hexshield',
    workerId: 'integration-worker-a',
    leaseToken: 'lease-token-a',
    nowMs: Date.parse(existing.observedAt),
    snapshot: input,
  });
}

function status(source: IntegrationAdapterSource, highWaterGeneration: number): IntegrationSourceStatus {
  return {
    source,
    status: 'healthy',
    highWaterGeneration,
    lastEventId: null,
    lastEventAt: null,
    lastSnapshotGeneration: highWaterGeneration,
    lastSnapshotAt: now,
    deadLetterCount: 0,
    lastErrorCode: null,
    updatedAt: now,
  };
}

function snapshot(source: IntegrationAdapterSource, sourceGeneration: number, data: JsonObject): IntegrationSnapshotV1 {
  const payloadDigestSha256 = sha256(canonicalJson(data));
  return {
    source,
    schemaVersion: 1,
    sourceGeneration,
    observedAt: now,
    validUntil: null,
    payloadDigestSha256,
    signature: {
      algorithm: 'external',
      keyId: `${source}-signing-v1`,
      digestSha256: payloadDigestSha256,
    },
    data,
  };
}
