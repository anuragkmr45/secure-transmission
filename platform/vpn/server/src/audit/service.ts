import { DomainError } from '../errors.js';
import { deriveSubkey } from '../auth/mfa.js';
import type { AuditEvent, AuditInput, JsonObject, Principal } from '../types.js';
import type { AuditQuery, ControlPlaneStore } from '../store/types.js';

export const MAX_AUDIT_EXPORT_BYTES = 64 * 1024 * 1024;

export type AuditExportFilters = Pick<
  AuditQuery,
  'actor_id' | 'action' | 'resource_type' | 'search'
>;

export interface AuditExportSnapshot {
  generated_at: string;
  event_count: number;
  first_sequence: number | null;
  last_sequence: number | null;
  ndjson: Buffer;
  verification: {
    valid: boolean;
    complete: boolean;
    checked_events: number;
    total_events: number;
    first_invalid_sequence: number | null;
    head_hash: string;
  };
}

export class AuditService {
  private readonly hmacKey: string;

  constructor(
    private readonly store: ControlPlaneStore,
    fieldEncryptionKey: string,
  ) {
    this.hmacKey = deriveSubkey(fieldEncryptionKey, 'audit-chain-hmac').toString('base64url');
  }

  record(input: AuditInput) {
    return this.store.appendAudit(input, this.hmacKey);
  }

  recordForPrincipal(
    principal: Principal | null,
    input: Omit<AuditInput, 'actor_type' | 'actor_id'>,
  ) {
    return this.record({
      ...input,
      actor_type: principal ? (principal.auth_type === 'session' ? 'identity' : 'service') : 'anonymous',
      actor_id: principal?.subject ?? 'anonymous',
    });
  }

  mutateForPrincipal<T>(
    principal: Principal,
    input: Omit<AuditInput, 'actor_type' | 'actor_id'>,
    operation: (transaction: ControlPlaneStore) => Promise<T>,
  ): Promise<T> {
    return this.store.auditedMutation({
      ...input,
      actor_type: principal.auth_type === 'session' ? 'identity' : 'service',
      actor_id: principal.subject,
    }, this.hmacKey, operation);
  }

  snapshotForPrincipal<T>(
    principal: Principal,
    input: Omit<AuditInput, 'actor_type' | 'actor_id'>,
    operation: (transaction: ControlPlaneStore) => Promise<T>,
  ): Promise<T> {
    return this.store.auditedSnapshot({
      ...input,
      actor_type: principal.auth_type === 'session' ? 'identity' : 'service',
      actor_id: principal.subject,
    }, this.hmacKey, operation);
  }

  mutate<T>(input: AuditInput, operation: (transaction: ControlPlaneStore) => Promise<T>): Promise<T> {
    return this.store.auditedMutation(input, this.hmacKey, operation);
  }

  list(query: AuditQuery) {
    return this.store.listAudit(query);
  }

  verify(limit = 100_000) {
    return this.store.verifyAudit(this.hmacKey, limit);
  }

  exportForPrincipal(
    principal: Principal,
    input: Omit<AuditInput, 'actor_type' | 'actor_id'>,
    filters: AuditExportFilters,
    maximumEvents = 10_000,
    maximumBytes = MAX_AUDIT_EXPORT_BYTES,
  ): Promise<AuditExportSnapshot> {
    if (!Number.isSafeInteger(maximumEvents) || maximumEvents < 1 || maximumEvents > 100_000) {
      throw new DomainError('AUDIT_EXPORT_LIMIT_INVALID', 'Audit export limit is invalid', 422);
    }
    if (!Number.isSafeInteger(maximumBytes) || maximumBytes < 1 || maximumBytes > MAX_AUDIT_EXPORT_BYTES) {
      throw new DomainError('AUDIT_EXPORT_LIMIT_INVALID', 'Audit export byte limit is invalid', 422);
    }
    const details = (input.details ?? {}) as JsonObject;
    return this.snapshotForPrincipal(principal, {
      ...input,
      details,
    }, async (transaction) => {
      const verification = await transaction.verifyAudit(this.hmacKey, 10_000);
      if (!verification.valid || !verification.complete) {
        throw new DomainError(
          'AUDIT_CHAIN_INVALID',
          'Audit export is blocked because ledger integrity verification failed',
          409,
        );
      }

      const events: AuditEvent[] = [];
      let page = 1;
      for (;;) {
        const result = await transaction.listAudit({
          ...filters,
          page,
          page_size: 100,
        });
        if (result.total > maximumEvents) {
          throw new DomainError(
            'AUDIT_EXPORT_TOO_LARGE',
            `Audit export contains more than the ${maximumEvents} event safety limit; narrow the filters`,
            413,
          );
        }
        events.push(...result.items);
        if (events.length >= result.total || result.items.length === 0) break;
        page += 1;
      }
      events.sort((left, right) => left.sequence - right.sequence);
      const generatedAt = new Date().toISOString();
      const firstSequence = events[0]?.sequence ?? null;
      const lastSequence = events.at(-1)?.sequence ?? null;
      const manifest = {
        kind: 'secure-transmission.audit-export.v1',
        generated_at: generatedAt,
        event_count: events.length,
        first_sequence: firstSequence,
        last_sequence: lastSequence,
        verification,
        filters,
        note: 'The audit.export event is appended atomically after this repeatable-read snapshot and therefore appears in the next export.',
      };
      const chunks: Buffer[] = [];
      let serializedBytes = appendNdjsonRecord(chunks, manifest, 0, maximumBytes);
      for (const event of events) {
        serializedBytes = appendNdjsonRecord(chunks, event, serializedBytes, maximumBytes);
      }
      const ndjson = Buffer.concat(chunks, serializedBytes);
      Object.assign(details, {
        exported_event_count: events.length,
        exported_byte_count: serializedBytes,
        first_sequence: firstSequence,
        last_sequence: lastSequence,
        verified_head_hash: verification.head_hash,
        export_snapshot_excludes_its_own_audit_event: true,
      });
      return {
        generated_at: generatedAt,
        event_count: events.length,
        first_sequence: firstSequence,
        last_sequence: lastSequence,
        ndjson,
        verification,
      };
    });
  }
}

function appendNdjsonRecord(
  chunks: Buffer[],
  record: AuditEvent | Record<string, unknown>,
  currentBytes: number,
  maximumBytes: number,
): number {
  const line = `${JSON.stringify(record)}\n`;
  const lineBytes = Buffer.byteLength(line, 'utf8');
  if (lineBytes > maximumBytes - currentBytes) {
    throw new DomainError(
      'AUDIT_EXPORT_TOO_LARGE',
      'Audit export exceeds the 64 MiB serialized safety limit; narrow the filters',
      413,
    );
  }
  chunks.push(Buffer.from(line, 'utf8'));
  return currentBytes + lineBytes;
}
