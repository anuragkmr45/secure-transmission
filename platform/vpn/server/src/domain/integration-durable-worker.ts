import { randomUUID } from 'node:crypto';
import { canonicalJson } from '../audit/canonical.js';
import { DomainError } from '../errors.js';
import type { IntegrationSourceStatus, JsonObject, SignatureInfo } from '../types.js';
import {
  assertNoForbiddenIntegrationMaterial,
  validateIntegrationEventV1,
  validateIntegrationSnapshot,
  type IntegrationAdapterSource,
  type IntegrationDeadLetter,
  type IntegrationEventV1,
  type IntegrationFenceLease,
  type IntegrationInboxStatus,
  type IntegrationOutboxMessage,
  type IntegrationSnapshotPollClient,
  type IntegrationSnapshotApplyResult,
  type IntegrationSnapshot,
} from './integration-adapter.js';

export interface IntegrationQueryResult<Row> {
  rows: Row[];
  rowCount: number | null;
}

export interface IntegrationQueryClient {
  query<Row = Record<string, unknown>>(text: string, values?: readonly unknown[]): Promise<IntegrationQueryResult<Row>>;
}

export interface IntegrationTransactionClient extends IntegrationQueryClient {
  release(): void;
}

export interface IntegrationPool extends IntegrationQueryClient {
  connect(): Promise<IntegrationTransactionClient>;
}

export interface DurableIntegrationRepository {
  getSourceStatus(source: IntegrationAdapterSource): Promise<IntegrationSourceStatus>;
  recordSourceFailure(input: { source: IntegrationAdapterSource; errorCode: string }): Promise<void>;
  acquireFence(input: {
    source: IntegrationAdapterSource;
    workerId: string;
    leaseToken: string;
    nowMs: number;
    ttlMs: number;
  }): Promise<IntegrationFenceLease>;
  receiveEvent(input: IntegrationEventV1): Promise<{
    outcome: IntegrationInboxStatus;
    highWaterGeneration: number;
    outboxMessageId: string | null;
  }>;
  applySnapshotWithFence(input: {
    source: IntegrationAdapterSource;
    workerId: string;
    leaseToken: string;
    nowMs: number;
    snapshot: IntegrationSnapshot;
  }): Promise<IntegrationSnapshotApplyResult>;
  claimDueOutbox(input: {
    workerId: string;
    nowMs: number;
    limit: number;
    claimTtlMs: number;
  }): Promise<IntegrationOutboxMessage[]>;
  markOutboxDelivered(messageId: string): Promise<IntegrationOutboxMessage>;
  recordOutboxFailure(input: {
    messageId: string;
    errorCode: string;
    nowMs: number;
  }): Promise<IntegrationOutboxMessage>;
}

export interface DurableIntegrationPollingWorkerResult {
  source: IntegrationAdapterSource;
  outcome: 'applied' | 'unchanged' | 'failed';
  highWaterGeneration: number | null;
  gapDetected: boolean;
  outboxMessageId: string | null;
  errorCode: string | null;
}

const MAXIMUM_OUTBOX_ATTEMPTS = 5;
const WORKER_IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/u;
const ERROR_CODE = /^[a-z][a-z0-9_:-]{0,63}$/u;

export class DurableIntegrationPollingWorker {
  private readonly clock: () => number;
  private readonly leaseTokenFactory: () => string;
  private readonly leaseTokens = new Map<IntegrationAdapterSource, string>();

  constructor(private readonly input: {
    repository: DurableIntegrationRepository;
    client: IntegrationSnapshotPollClient;
    workerId: string;
    fenceTtlMs: number;
    clock?: () => number;
    leaseTokenFactory?: () => string;
  }) {
    validateWorkerId(input.workerId);
    validateFenceTtl(input.fenceTtlMs);
    this.clock = input.clock ?? (() => Date.now());
    this.leaseTokenFactory = input.leaseTokenFactory ?? (() => randomUUID());
  }

  async pollSource(source: IntegrationAdapterSource): Promise<DurableIntegrationPollingWorkerResult> {
    const nowMs = this.clock();
    const leaseToken = this.leaseToken(source);
    try {
      await this.input.repository.acquireFence({
        source,
        workerId: this.input.workerId,
        leaseToken,
        nowMs,
        ttlMs: this.input.fenceTtlMs,
      });
      const status = await this.input.repository.getSourceStatus(source);
      const snapshot = await this.input.client.fetchSnapshot({
        source,
        afterGeneration: status.highWaterGeneration,
      });
      const applied = await this.input.repository.applySnapshotWithFence({
        source,
        workerId: this.input.workerId,
        leaseToken,
        nowMs: this.clock(),
        snapshot,
      });
      return {
        source,
        outcome: applied.outcome,
        highWaterGeneration: applied.highWaterGeneration,
        gapDetected: applied.gapDetected,
        outboxMessageId: applied.outboxMessageId,
        errorCode: null,
      };
    } catch (error) {
      const errorCode = error instanceof DomainError ? error.code : 'INTEGRATION_DURABLE_WORKER_FAILURE';
      if (errorCode !== 'INTEGRATION_FENCE_HELD') {
        try {
          await this.input.repository.recordSourceFailure({
            source,
            errorCode: errorCode.toLowerCase(),
          });
        } catch {
          // Preserve the polling failure as the primary result. Database
          // status-write failure is observable through worker logs/heartbeat.
        }
      }
      return {
        source,
        outcome: 'failed',
        highWaterGeneration: null,
        gapDetected: false,
        outboxMessageId: null,
        errorCode,
      };
    }
  }

  async pollAll(sources: readonly IntegrationAdapterSource[]): Promise<DurableIntegrationPollingWorkerResult[]> {
    const results: DurableIntegrationPollingWorkerResult[] = [];
    for (const source of sources) results.push(await this.pollSource(source));
    return results;
  }

  private leaseToken(source: IntegrationAdapterSource): string {
    const existing = this.leaseTokens.get(source);
    if (existing) return existing;
    const created = this.leaseTokenFactory();
    this.leaseTokens.set(source, created);
    return created;
  }
}

export class PostgresIntegrationAdapterRepository implements DurableIntegrationRepository {
  private readonly idFactory: () => string;

  constructor(private readonly input: {
    pool: IntegrationPool;
    idFactory?: () => string;
  }) {
    this.idFactory = input.idFactory ?? (() => randomUUID());
  }

  async getSourceStatus(source: IntegrationAdapterSource): Promise<IntegrationSourceStatus> {
    validateSource(source);
    const result = await this.input.pool.query<IntegrationSourceStatusRow>(
      'SELECT * FROM integration_source_status WHERE source=$1',
      [source],
    );
    return result.rows[0] ? sourceStatusFromRow(result.rows[0]) : defaultSourceStatus(source);
  }

  async recordSourceFailure(input: { source: IntegrationAdapterSource; errorCode: string }): Promise<void> {
    validateSource(input.source);
    validateErrorCode(input.errorCode);
    await this.inTransaction(async (client) => {
      await lockSource(client, input.source);
      const status = await selectSourceStatusForUpdate(client, input.source);
      await upsertSourceStatus(client, {
        ...status,
        status: 'degraded',
        lastErrorCode: input.errorCode,
        updatedAt: new Date().toISOString(),
      });
    });
  }

  async acquireFence(input: {
    source: IntegrationAdapterSource;
    workerId: string;
    leaseToken: string;
    nowMs: number;
    ttlMs: number;
  }): Promise<IntegrationFenceLease> {
    validateSource(input.source);
    validateWorkerId(input.workerId);
    validateWorkerId(input.leaseToken);
    validateNowMs(input.nowMs);
    validateFenceTtl(input.ttlMs);
    const result = await this.input.pool.query<IntegrationFenceRow>(
      `INSERT INTO integration_fences(source,worker_id,lease_token,expires_at,updated_at)
       VALUES($1,$2,$3,to_timestamp(($4::numeric + $5::numeric) / 1000),to_timestamp($4::numeric / 1000))
       ON CONFLICT(source) DO UPDATE SET
         worker_id=excluded.worker_id,
         lease_token=excluded.lease_token,
         expires_at=excluded.expires_at,
         updated_at=excluded.updated_at
       WHERE integration_fences.expires_at <= to_timestamp($4::numeric / 1000)
          OR (integration_fences.worker_id=$2 AND integration_fences.lease_token=$3)
       RETURNING source,worker_id,lease_token,(extract(epoch from expires_at) * 1000)::bigint AS expires_at_ms`,
      [input.source, input.workerId, input.leaseToken, input.nowMs, input.ttlMs],
    );
    if (!result.rows[0]) {
      throw new DomainError('INTEGRATION_FENCE_HELD', 'Integration source is currently fenced by another worker', 409);
    }
    return fenceFromRow(result.rows[0]);
  }

  async receiveEvent(input: IntegrationEventV1): Promise<{
    outcome: IntegrationInboxStatus;
    highWaterGeneration: number;
    outboxMessageId: string | null;
  }> {
    validateIntegrationEventV1(input);
    validateSource(input.source);
    const source = input.source;
    return this.inTransaction(async (client) => {
      await lockSource(client, source);
      const existing = await client.query<IntegrationEventRow>(
        `SELECT * FROM integration_events WHERE event_id=$1 FOR UPDATE`,
        [input.eventId],
      );
      const existingEvent = existing.rows[0] ? eventFromRow(existing.rows[0]) : null;
      if (existingEvent) {
        if (canonicalJson(normalizeEvent(existingEvent)) !== canonicalJson(normalizeEvent(input))) {
          throw new DomainError('INTEGRATION_IDEMPOTENCY_CONFLICT', 'Integration event ID was reused with different content', 409);
        }
        const status = await selectSourceStatusForUpdate(client, source);
        return {
          outcome: 'duplicate',
          highWaterGeneration: status.highWaterGeneration,
          outboxMessageId: null,
        };
      }

      const status = await selectSourceStatusForUpdate(client, source);
      if (status.updatedAt !== null && input.generation <= status.highWaterGeneration) {
        throw new DomainError('INTEGRATION_STALE_GENERATION', 'Integration event generation does not advance the source high-water mark', 409);
      }

      await client.query(
        `INSERT INTO integration_inbox(
           event_id,source,event_type,aggregate_id,aggregate_version,generation,
           payload_digest_sha256,payload,signature,status,received_at
         )
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'accepted',clock_timestamp())`,
        [
          input.eventId,
          input.source,
          input.type,
          input.aggregateId,
          input.aggregateVersion,
          input.generation,
          input.payloadDigestSha256.toLowerCase(),
          input.data,
          input.signature,
        ],
      );
      await client.query(
        `INSERT INTO integration_events(
           event_id,source,event_type,schema_version,aggregate_id,aggregate_version,
           generation,correlation_id,change_id,event_at,valid_from,valid_until,
           payload_digest_sha256,signature,data,received_at
         )
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,clock_timestamp())`,
        [
          input.eventId,
          input.source,
          input.type,
          input.schemaVersion,
          input.aggregateId,
          input.aggregateVersion,
          input.generation,
          input.correlationId,
          input.changeId ?? null,
          input.eventAt,
          input.validFrom,
          input.validUntil ?? null,
          input.payloadDigestSha256.toLowerCase(),
          input.signature,
          input.data,
        ],
      );
      const outbox = await insertOutbox(client, this.idFactory(), {
        source: input.source,
        kind: 'integration.event.accepted',
        referenceId: input.eventId,
        generation: input.generation,
        payloadDigestSha256: input.payloadDigestSha256.toLowerCase(),
        payload: {
          schemaVersion: 1,
          eventId: input.eventId,
          eventType: input.type,
          generation: input.generation,
          payloadDigestSha256: input.payloadDigestSha256.toLowerCase(),
        },
      });
      await upsertSourceStatus(client, {
        ...status,
        status: 'healthy',
        highWaterGeneration: input.generation,
        lastEventId: input.eventId,
        lastEventAt: input.eventAt,
        lastErrorCode: null,
        updatedAt: new Date().toISOString(),
      });
      return {
        outcome: 'accepted',
        highWaterGeneration: input.generation,
        outboxMessageId: outbox.id,
      };
    });
  }

  async applySnapshotWithFence(input: {
    source: IntegrationAdapterSource;
    workerId: string;
    leaseToken: string;
    nowMs: number;
    snapshot: IntegrationSnapshot;
  }): Promise<IntegrationSnapshotApplyResult> {
    validateSource(input.source);
    validateWorkerId(input.workerId);
    validateWorkerId(input.leaseToken);
    validateNowMs(input.nowMs);
    validateIntegrationSnapshot(input.snapshot);
    if (input.snapshot.source !== input.source) {
      throw new DomainError('INTEGRATION_SOURCE_MISMATCH', 'Integration snapshot source must match the fenced source', 422);
    }

    return this.inTransaction(async (client) => {
      await assertCurrentFence(client, input);
      await lockSource(client, input.source);
      const status = await selectSourceStatusForUpdate(client, input.source);
      if (status.updatedAt !== null && input.snapshot.sourceGeneration < status.highWaterGeneration) {
        throw new DomainError('INTEGRATION_STALE_GENERATION', 'Integration snapshot generation is older than the source high-water mark', 409);
      }
      const currentSnapshot = await client.query<{
        schema_version: string | number;
        source_generation: string | number;
        observed_at: string | Date;
        payload_digest_sha256: string;
        projection_scope: JsonObject | null;
      }>(
        `SELECT schema_version,source_generation,observed_at,payload_digest_sha256,projection_scope
         FROM integration_snapshots
         WHERE source=$1
         FOR UPDATE`,
        [input.source],
      );
      const existing = currentSnapshot.rows[0];
      if (existing && Number(existing.source_generation) === input.snapshot.sourceGeneration) {
        const incomingScope = input.snapshot.schemaVersion === 2 ? input.snapshot.projectionScope : null;
        if (
          existing.payload_digest_sha256.toLowerCase() !== input.snapshot.payloadDigestSha256.toLowerCase()
          || Number(existing.schema_version) !== input.snapshot.schemaVersion
          || canonicalJson(existing.projection_scope) !== canonicalJson(incomingScope)
        ) {
          throw new DomainError('INTEGRATION_GENERATION_CONFLICT', 'Integration snapshot generation was reused with different content', 409);
        }
        if (Date.parse(input.snapshot.observedAt) < Date.parse(iso(existing.observed_at))) {
          throw new DomainError(
            'INTEGRATION_SNAPSHOT_ENVELOPE_ROLLBACK',
            'Integration snapshot envelope time moved backwards at the current generation',
            409,
          );
        }
        await client.query(
          `UPDATE integration_snapshots
           SET observed_at=$2,
               valid_until=$3,
               signature=$4,
               updated_at=clock_timestamp()
           WHERE source=$1
             AND source_generation=$5
             AND payload_digest_sha256=$6`,
          [
            input.source,
            input.snapshot.observedAt,
            input.snapshot.validUntil ?? null,
            input.snapshot.signature,
            input.snapshot.sourceGeneration,
            input.snapshot.payloadDigestSha256.toLowerCase(),
          ],
        );
        const preserveGap = status.lastErrorCode === 'integration_generation_gap';
        await upsertSourceStatus(client, {
          ...status,
          status: preserveGap ? 'degraded' : 'healthy',
          lastSnapshotGeneration: input.snapshot.sourceGeneration,
          lastSnapshotAt: input.snapshot.observedAt,
          lastErrorCode: preserveGap ? status.lastErrorCode : null,
          updatedAt: new Date().toISOString(),
        });
        return {
          outcome: 'unchanged',
          highWaterGeneration: status.highWaterGeneration,
          gapDetected: false,
          outboxMessageId: null,
        };
      }
      const gapDetected = status.updatedAt !== null && input.snapshot.sourceGeneration > status.highWaterGeneration + 1;
      const highWaterGeneration = Math.max(status.highWaterGeneration, input.snapshot.sourceGeneration);

      await client.query(
         `INSERT INTO integration_snapshots(
            source,schema_version,source_generation,observed_at,valid_until,
            payload_digest_sha256,signature,data,projection_scope,updated_at
          )
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,clock_timestamp())
         ON CONFLICT(source) DO UPDATE SET
           schema_version=excluded.schema_version,
           source_generation=excluded.source_generation,
           observed_at=excluded.observed_at,
           valid_until=excluded.valid_until,
           payload_digest_sha256=excluded.payload_digest_sha256,
           signature=excluded.signature,
           data=excluded.data,
           projection_scope=excluded.projection_scope,
           updated_at=clock_timestamp()
         WHERE integration_snapshots.source_generation <= excluded.source_generation`,
        [
          input.snapshot.source,
          input.snapshot.schemaVersion,
          input.snapshot.sourceGeneration,
          input.snapshot.observedAt,
          input.snapshot.validUntil ?? null,
          input.snapshot.payloadDigestSha256.toLowerCase(),
          input.snapshot.signature,
          input.snapshot.data,
          input.snapshot.schemaVersion === 2 ? input.snapshot.projectionScope : null,
        ],
      );

      const kind = gapDetected ? 'integration.snapshot.gap_detected' : 'integration.snapshot.applied';
      const outbox = await insertOutbox(client, this.idFactory(), {
        source: input.snapshot.source,
        kind,
        referenceId: `${input.snapshot.source}:${input.snapshot.sourceGeneration}`,
        generation: input.snapshot.sourceGeneration,
        payloadDigestSha256: input.snapshot.payloadDigestSha256.toLowerCase(),
        payload: {
          schemaVersion: 1,
          source: input.snapshot.source,
          sourceGeneration: input.snapshot.sourceGeneration,
          gapDetected,
          payloadDigestSha256: input.snapshot.payloadDigestSha256.toLowerCase(),
        },
      });

      let nextDeadLetterCount = status.deadLetterCount;
      let nextStatus: IntegrationSourceStatus['status'] = 'healthy';
      let lastErrorCode: string | null = null;
      if (gapDetected) {
        nextDeadLetterCount += 1;
        nextStatus = 'degraded';
        lastErrorCode = 'integration_generation_gap';
        await insertDeadLetter(client, this.idFactory(), {
          source: input.snapshot.source,
          referenceType: 'snapshot',
          referenceId: `${input.snapshot.source}:${input.snapshot.sourceGeneration}`,
          generation: input.snapshot.sourceGeneration,
          errorCode: lastErrorCode,
          message: 'Snapshot generation indicates missed integration events',
          payloadDigestSha256: input.snapshot.payloadDigestSha256.toLowerCase(),
        });
      }

      await upsertSourceStatus(client, {
        ...status,
        status: nextStatus,
        highWaterGeneration,
        lastSnapshotGeneration: input.snapshot.sourceGeneration,
        lastSnapshotAt: input.snapshot.observedAt,
        deadLetterCount: nextDeadLetterCount,
        lastErrorCode,
        updatedAt: new Date().toISOString(),
      });

      return {
        outcome: 'applied',
        highWaterGeneration,
        gapDetected,
        outboxMessageId: outbox.id,
      };
    });
  }

  async claimDueOutbox(input: {
    workerId: string;
    nowMs: number;
    limit: number;
    claimTtlMs: number;
  }): Promise<IntegrationOutboxMessage[]> {
    validateWorkerId(input.workerId);
    validateNowMs(input.nowMs);
    validatePositiveLimit(input.limit);
    validateFenceTtl(input.claimTtlMs);
    const result = await this.input.pool.query<IntegrationOutboxRow>(
      `WITH due AS (
         SELECT id FROM integration_outbox
         WHERE status='pending' AND next_attempt_at <= to_timestamp($1::numeric / 1000)
         ORDER BY next_attempt_at ASC, created_at ASC, id ASC
         LIMIT $2
         FOR UPDATE SKIP LOCKED
       ), claimed AS (
         UPDATE integration_outbox
         SET status='claimed',
             claimed_by=$3,
             claim_expires_at=to_timestamp(($1::numeric + $4::numeric) / 1000),
             last_error_code=NULL
         WHERE id IN (SELECT id FROM due)
         RETURNING *
       )
       SELECT * FROM claimed`,
      [input.nowMs, input.limit, input.workerId, input.claimTtlMs],
    );
    return result.rows.map(outboxFromRow);
  }

  async markOutboxDelivered(messageId: string): Promise<IntegrationOutboxMessage> {
    validateIdentifier(messageId, 'Integration outbox message ID');
    const result = await this.input.pool.query<IntegrationOutboxRow>(
      `UPDATE integration_outbox
       SET status='delivered',
           delivered_at=clock_timestamp(),
           claimed_by=NULL,
           claim_expires_at=NULL,
           last_error_code=NULL
       WHERE id=$1 AND status IN ('pending','claimed')
       RETURNING *`,
      [messageId],
    );
    if (!result.rows[0]) {
      throw new DomainError('INTEGRATION_OUTBOX_NOT_FOUND_OR_TERMINAL', 'Integration outbox message was not found or is already terminal', 409);
    }
    return outboxFromRow(result.rows[0]);
  }

  async recordOutboxFailure(input: {
    messageId: string;
    errorCode: string;
    nowMs: number;
  }): Promise<IntegrationOutboxMessage> {
    validateIdentifier(input.messageId, 'Integration outbox message ID');
    validateErrorCode(input.errorCode);
    validateNowMs(input.nowMs);
    return this.inTransaction(async (client) => {
      const existing = await client.query<IntegrationOutboxRow>(
        `SELECT * FROM integration_outbox WHERE id=$1 FOR UPDATE`,
        [input.messageId],
      );
      const row = existing.rows[0];
      if (!row) throw new DomainError('INTEGRATION_OUTBOX_NOT_FOUND', 'Integration outbox message was not found', 404);
      if (row.status !== 'pending' && row.status !== 'claimed') {
        throw new DomainError('INTEGRATION_OUTBOX_TERMINAL', 'Integration outbox message is already terminal', 409);
      }
      const attempts = Number(row.attempts) + 1;
      if (attempts >= MAXIMUM_OUTBOX_ATTEMPTS) {
        const updated = await client.query<IntegrationOutboxRow>(
          `UPDATE integration_outbox
           SET status='dead_letter',
               attempts=$2,
               claimed_by=NULL,
               claim_expires_at=NULL,
               last_error_code=$3
           WHERE id=$1
           RETURNING *`,
          [input.messageId, attempts, input.errorCode],
        );
        await insertDeadLetter(client, this.idFactory(), {
          source: String(row.source),
          referenceType: 'outbox',
          referenceId: String(row.id),
          generation: Number(row.generation),
          errorCode: input.errorCode,
          message: 'Integration outbox retry budget exhausted',
          payloadDigestSha256: String(row.payload_digest_sha256),
        });
        await incrementDeadLetterStatus(client, String(row.source), input.errorCode);
        return outboxFromRow(updated.rows[0]!);
      }
      const updated = await client.query<IntegrationOutboxRow>(
        `UPDATE integration_outbox
         SET status='pending',
             attempts=$2,
             next_attempt_at=to_timestamp(($3::numeric + $4::numeric) / 1000),
             claimed_by=NULL,
             claim_expires_at=NULL,
             last_error_code=$5
         WHERE id=$1
         RETURNING *`,
        [input.messageId, attempts, input.nowMs, retryDelayMs(attempts), input.errorCode],
      );
      return outboxFromRow(updated.rows[0]!);
    });
  }

  private async inTransaction<T>(operation: (client: IntegrationQueryClient) => Promise<T>): Promise<T> {
    const client = await this.input.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await operation(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }
}

interface IntegrationSourceStatusRow {
  source: string;
  status: IntegrationSourceStatus['status'];
  high_water_generation: string | number;
  last_event_id: string | null;
  last_event_at: string | Date | null;
  last_snapshot_generation: string | number | null;
  last_snapshot_at: string | Date | null;
  dead_letter_count: string | number;
  last_error_code: string | null;
  updated_at: string | Date | null;
}

interface IntegrationFenceRow {
  source: string;
  worker_id: string;
  lease_token: string;
  expires_at_ms: string | number;
}

interface IntegrationEventRow {
  event_id: string;
  source: string;
  event_type: string;
  schema_version: string | number;
  aggregate_id: string;
  aggregate_version: string | number;
  generation: string | number;
  correlation_id: string;
  change_id: string | null;
  event_at: string | Date;
  valid_from: string | Date;
  valid_until: string | Date | null;
  payload_digest_sha256: string;
  signature: SignatureInfo;
  data: JsonObject;
}

interface IntegrationOutboxRow {
  id: string;
  source: string;
  message_type: IntegrationOutboxMessage['kind'];
  reference_id: string;
  generation: string | number;
  payload_digest_sha256: string;
  status: IntegrationOutboxMessage['status'];
  attempts: string | number;
  next_attempt_at: string | Date;
  last_error_code: string | null;
}

async function lockSource(client: IntegrationQueryClient, source: string): Promise<void> {
  await client.query(
    `SELECT pg_advisory_xact_lock(hashtextextended('integration-source:' || $1::text, 0))`,
    [source],
  );
}

async function selectSourceStatusForUpdate(
  client: IntegrationQueryClient,
  source: IntegrationAdapterSource,
): Promise<IntegrationSourceStatus> {
  const result = await client.query<IntegrationSourceStatusRow>(
    `SELECT * FROM integration_source_status WHERE source=$1 FOR UPDATE`,
    [source],
  );
  return result.rows[0] ? sourceStatusFromRow(result.rows[0]) : defaultSourceStatus(source);
}

async function assertCurrentFence(
  client: IntegrationQueryClient,
  input: { source: IntegrationAdapterSource; workerId: string; leaseToken: string; nowMs: number },
): Promise<void> {
  const result = await client.query<{ ok: number }>(
    `SELECT 1 AS ok
     FROM integration_fences
     WHERE source=$1
       AND worker_id=$2
       AND lease_token=$3
       AND expires_at > to_timestamp($4::numeric / 1000)`,
    [input.source, input.workerId, input.leaseToken, input.nowMs],
  );
  if (result.rowCount !== 1) {
    throw new DomainError('INTEGRATION_FENCE_REQUIRED', 'Integration worker does not hold a current source fence', 409);
  }
}

async function insertOutbox(
  client: IntegrationQueryClient,
  id: string,
  input: {
    source: string;
    kind: IntegrationOutboxMessage['kind'];
    referenceId: string;
    generation: number;
    payloadDigestSha256: string;
    payload: JsonObject;
  },
): Promise<IntegrationOutboxMessage> {
  assertNoForbiddenIntegrationMaterial(input.payload);
  const result = await client.query<IntegrationOutboxRow>(
    `INSERT INTO integration_outbox(
       id,source,message_type,reference_id,generation,payload_digest_sha256,
       payload,status,attempts,next_attempt_at,created_at
     )
     VALUES($1,$2,$3,$4,$5,$6,$7,'pending',0,clock_timestamp(),clock_timestamp())
     RETURNING *`,
    [id, input.source, input.kind, input.referenceId, input.generation, input.payloadDigestSha256, input.payload],
  );
  return outboxFromRow(result.rows[0]!);
}

async function insertDeadLetter(
  client: IntegrationQueryClient,
  id: string,
  input: Omit<IntegrationDeadLetter, 'id' | 'createdAt'> & { message: string },
): Promise<void> {
  await client.query(
    `INSERT INTO integration_dead_letters(
       id,source,reference_type,reference_id,generation,error_code,
       error_message,payload_digest_sha256,created_at
     )
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp())`,
    [
      id,
      input.source,
      input.referenceType,
      input.referenceId,
      input.generation,
      input.errorCode,
      input.message,
      input.payloadDigestSha256,
    ],
  );
}

async function upsertSourceStatus(client: IntegrationQueryClient, status: IntegrationSourceStatus): Promise<void> {
  await client.query(
    `INSERT INTO integration_source_status(
       source,status,high_water_generation,last_event_id,last_event_at,
       last_snapshot_generation,last_snapshot_at,dead_letter_count,
       last_error_code,updated_at
     )
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,clock_timestamp())
     ON CONFLICT(source) DO UPDATE SET
       status=excluded.status,
       high_water_generation=GREATEST(integration_source_status.high_water_generation, excluded.high_water_generation),
       last_event_id=excluded.last_event_id,
       last_event_at=excluded.last_event_at,
       last_snapshot_generation=excluded.last_snapshot_generation,
       last_snapshot_at=excluded.last_snapshot_at,
       dead_letter_count=excluded.dead_letter_count,
       last_error_code=excluded.last_error_code,
       updated_at=clock_timestamp()`,
    [
      status.source,
      status.status,
      status.highWaterGeneration,
      status.lastEventId,
      status.lastEventAt,
      status.lastSnapshotGeneration,
      status.lastSnapshotAt,
      status.deadLetterCount,
      status.lastErrorCode,
    ],
  );
}

async function incrementDeadLetterStatus(client: IntegrationQueryClient, source: string, errorCode: string): Promise<void> {
  await client.query(
    `UPDATE integration_source_status
     SET status='degraded',
         dead_letter_count=dead_letter_count+1,
         last_error_code=$2,
         updated_at=clock_timestamp()
     WHERE source=$1`,
    [source, errorCode],
  );
}

function sourceStatusFromRow(row: IntegrationSourceStatusRow): IntegrationSourceStatus {
  return {
    source: row.source,
    status: row.status,
    highWaterGeneration: Number(row.high_water_generation),
    lastEventId: row.last_event_id,
    lastEventAt: nullableIso(row.last_event_at),
    lastSnapshotGeneration: row.last_snapshot_generation === null ? null : Number(row.last_snapshot_generation),
    lastSnapshotAt: nullableIso(row.last_snapshot_at),
    deadLetterCount: Number(row.dead_letter_count),
    lastErrorCode: row.last_error_code,
    updatedAt: nullableIso(row.updated_at),
  };
}

function defaultSourceStatus(source: string): IntegrationSourceStatus {
  return {
    source,
    status: 'unknown',
    highWaterGeneration: 0,
    lastEventId: null,
    lastEventAt: null,
    lastSnapshotGeneration: null,
    lastSnapshotAt: null,
    deadLetterCount: 0,
    lastErrorCode: null,
    updatedAt: null,
  };
}

function fenceFromRow(row: IntegrationFenceRow): IntegrationFenceLease {
  return {
    source: row.source,
    workerId: row.worker_id,
    leaseToken: row.lease_token,
    expiresAtMs: Number(row.expires_at_ms),
  };
}

function eventFromRow(row: IntegrationEventRow): IntegrationEventV1 {
  return {
    eventId: row.event_id,
    source: row.source,
    type: row.event_type,
    schemaVersion: Number(row.schema_version),
    aggregateId: row.aggregate_id,
    aggregateVersion: Number(row.aggregate_version),
    generation: Number(row.generation),
    correlationId: row.correlation_id,
    changeId: row.change_id,
    eventAt: iso(row.event_at),
    validFrom: iso(row.valid_from),
    validUntil: nullableIso(row.valid_until),
    payloadDigestSha256: row.payload_digest_sha256.toLowerCase(),
    signature: row.signature,
    data: row.data,
  };
}

function outboxFromRow(row: IntegrationOutboxRow): IntegrationOutboxMessage {
  return {
    id: row.id,
    source: row.source,
    kind: row.message_type,
    referenceId: row.reference_id,
    generation: Number(row.generation),
    payloadDigestSha256: row.payload_digest_sha256.toLowerCase(),
    status: row.status,
    attempts: Number(row.attempts),
    nextAttemptAt: iso(row.next_attempt_at),
    lastErrorCode: row.last_error_code,
  };
}

function normalizeEvent(input: IntegrationEventV1): IntegrationEventV1 {
  return {
    ...input,
    changeId: input.changeId ?? null,
    validUntil: input.validUntil ?? null,
    payloadDigestSha256: input.payloadDigestSha256.toLowerCase(),
    signature: {
      ...input.signature,
      digestSha256: input.signature.digestSha256.toLowerCase(),
    },
  };
}

function validateSource(source: string): asserts source is IntegrationAdapterSource {
  if (source !== 'hexdns' && source !== 'hexshield') {
    throw new DomainError('INTEGRATION_SOURCE_UNSUPPORTED', 'Integration source is not supported', 422);
  }
}

function validateWorkerId(value: string): void {
  if (!WORKER_IDENTIFIER.test(value)) {
    throw new DomainError('INTEGRATION_WORKER_ID_INVALID', 'Integration worker identifier is invalid', 422);
  }
}

function validateFenceTtl(value: number): void {
  if (!Number.isSafeInteger(value) || value < 1000 || value > 300_000) {
    throw new DomainError('INTEGRATION_FENCE_TTL_INVALID', 'Integration fence TTL is invalid', 422);
  }
}

function validateNowMs(value: number): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new DomainError('INTEGRATION_TIME_INVALID', 'Integration worker timestamp is invalid', 422);
  }
}

function validatePositiveLimit(value: number): void {
  if (!Number.isSafeInteger(value) || value < 1 || value > 1000) {
    throw new DomainError('INTEGRATION_OUTBOX_CLAIM_INVALID', 'Integration outbox claim limit is invalid', 422);
  }
}

function validateIdentifier(value: string, label: string): void {
  if (!WORKER_IDENTIFIER.test(value)) {
    throw new DomainError('INTEGRATION_IDENTIFIER_INVALID', `${label} is invalid`, 422);
  }
}

function validateErrorCode(value: string): void {
  if (!ERROR_CODE.test(value)) {
    throw new DomainError('INTEGRATION_OUTBOX_FAILURE_INVALID', 'Integration outbox failure code is invalid', 422);
  }
}

function retryDelayMs(attempts: number): number {
  return Math.min(30_000, 1000 * (2 ** Math.max(0, attempts - 1)));
}

function iso(value: string | Date): string {
  if (value instanceof Date) return value.toISOString();
  return new Date(value).toISOString();
}

function nullableIso(value: string | Date | null): string | null {
  return value === null ? null : iso(value);
}
