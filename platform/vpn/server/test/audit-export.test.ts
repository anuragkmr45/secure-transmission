import { createHash } from 'node:crypto';
import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import { AuditService, type AuditExportSnapshot } from '../src/audit/service.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerAuditRoutes } from '../src/routes/audit.js';
import type { AuditQuery, ControlPlaneStore } from '../src/store/types.js';
import type { AuditEvent, AuditInput, Page, Principal } from '../src/types.js';

const principal: Principal = {
  auth_type: 'session',
  id: '11111111-1111-4111-8111-111111111111',
  subject: '11111111-1111-4111-8111-111111111111',
  roles: ['auditor'],
  permissions: ['audit:read'],
  session_id: '22222222-2222-4222-8222-222222222222',
  auth_epoch: 1,
  authentication_methods: ['pwd', 'totp'],
  authenticated_at: '2026-08-09T00:00:00.000Z',
  mfa_authenticated_at: '2026-08-09T00:00:00.000Z',
};

describe('audit export', () => {
  it('lists the same bounded search filter that the activity UI can export', async () => {
    let receivedQuery: AuditQuery | undefined;
    const audit = {
      list: (query: AuditQuery) => {
        receivedQuery = query;
        return { items: [], total: 0, page: query.page, page_size: query.page_size };
      },
    } as unknown as AuditService;
    const guard = {
      require: () => async (request: { principal: Principal | null }) => {
        request.principal = principal;
      },
    } as unknown as AuthGuard;
    const app = Fastify({ logger: false });
    await registerAuditRoutes(app, { audit, guard });

    const response = await app.inject({
      method: 'GET',
      url: '/audit-events?page=2&page_size=25&search=device%20revoke',
    });

    expect(response.statusCode).toBe(200);
    expect(receivedQuery).toEqual({
      page: 2,
      page_size: 25,
      search: 'device revoke',
    });
    await app.close();
  });

  it('exports one coherent verified snapshot in sequence order and audits the export', async () => {
    const store = new ExportStore([event(3), event(2), event(1)]);
    const service = new AuditService(
      store as unknown as ControlPlaneStore,
      'field-key-with-at-least-thirty-two-bytes',
    );

    const snapshot = await service.exportForPrincipal(principal, {
      action: 'audit.export',
      resource_type: 'audit_event',
      result: 'success',
      request_id: 'request-1',
      details: { actor_filter_present: false },
    }, { action: 'device_posture.check_in' });

    const records = snapshot.ndjson.toString('utf8').trimEnd().split('\n').map((line) => JSON.parse(line));
    expect(records.slice(1).map((item) => item.sequence)).toEqual([1, 2, 3]);
    expect(records[0]).toMatchObject({
      kind: 'secure-transmission.audit-export.v1',
      event_count: 3,
      first_sequence: 1,
      last_sequence: 3,
    });
    expect(snapshot.event_count).toBe(3);
    expect(snapshot.verification).toMatchObject({ valid: true, complete: true, total_events: 3 });
    expect(store.committedAudits).toHaveLength(1);
    expect(store.committedAudits[0]).toMatchObject({
      actor_type: 'identity',
      actor_id: principal.subject,
      action: 'audit.export',
      details: {
        exported_event_count: 3,
        exported_byte_count: snapshot.ndjson.byteLength,
        first_sequence: 1,
        last_sequence: 3,
        export_snapshot_excludes_its_own_audit_event: true,
      },
    });
    expect(store.queries.every((query) => query.action === 'device_posture.check_in')).toBe(true);
  });

  it('blocks export and success-audit commit when ledger verification fails', async () => {
    const store = new ExportStore([event(1)], false);
    const service = new AuditService(
      store as unknown as ControlPlaneStore,
      'field-key-with-at-least-thirty-two-bytes',
    );

    await expect(service.exportForPrincipal(principal, {
      action: 'audit.export',
      resource_type: 'audit_event',
      result: 'success',
    }, {})).rejects.toMatchObject({ code: 'AUDIT_CHAIN_INVALID', statusCode: 409 });
    expect(store.committedAudits).toHaveLength(0);
  });

  it('blocks an oversized serialized snapshot before committing its success audit', async () => {
    const oversizedEvent = {
      ...event(1),
      details: { evidence: 'x'.repeat(2_000) },
    };
    const store = new ExportStore([oversizedEvent]);
    const service = new AuditService(
      store as unknown as ControlPlaneStore,
      'field-key-with-at-least-thirty-two-bytes',
    );

    await expect(service.exportForPrincipal(principal, {
      action: 'audit.export',
      resource_type: 'audit_event',
      result: 'success',
    }, {}, 10_000, 1_024)).rejects.toMatchObject({
      code: 'AUDIT_EXPORT_TOO_LARGE',
      statusCode: 413,
    });
    expect(store.committedAudits).toHaveLength(0);
  });

  it('serves NDJSON with a matching independent content digest and safe filename', async () => {
    const body = Buffer.from([
      JSON.stringify({
        kind: 'secure-transmission.audit-export.v1',
        generated_at: '2026-08-09T12:34:56.789Z',
        event_count: 1,
        first_sequence: 1,
        last_sequence: 1,
        verification: { valid: true },
      }),
      JSON.stringify(event(1)),
      '',
    ].join('\n'), 'utf8');
    const exported: AuditExportSnapshot = {
      generated_at: '2026-08-09T12:34:56.789Z',
      event_count: 1,
      first_sequence: 1,
      last_sequence: 1,
      ndjson: body,
      verification: {
        valid: true,
        complete: true,
        checked_events: 1,
        total_events: 1,
        first_invalid_sequence: null,
        head_hash: 'b'.repeat(64),
      },
    };
    let receivedFilters: unknown;
    const audit = {
      list: () => undefined,
      verify: () => undefined,
      exportForPrincipal: async (_principal: Principal, _input: unknown, filters: unknown) => {
        receivedFilters = filters;
        return exported;
      },
    } as unknown as AuditService;
    const guard = {
      require: () => async (request: { principal: Principal | null }) => {
        request.principal = principal;
      },
    } as unknown as AuthGuard;
    const app = Fastify({ logger: false });
    await registerAuditRoutes(app, { audit, guard });

    const response = await app.inject({
      method: 'GET',
      url: '/audit-events/export?action=device_posture.check_in',
    });

    expect(response.statusCode).toBe(200);
    expect(receivedFilters).toEqual({ action: 'device_posture.check_in' });
    expect(response.headers['content-type']).toMatch(/^application\/x-ndjson/u);
    expect(response.headers['content-disposition']).toBe(
      'attachment; filename="secure-transmission-audit-20260809T123456789Z.jsonl"',
    );
    expect(response.headers['content-length']).toBe(String(body.byteLength));
    expect(response.headers['x-content-sha256']).toBe(
      createHash('sha256').update(response.rawPayload).digest('hex'),
    );
    expect(JSON.parse(response.body.split('\n')[0]!)).toMatchObject({
      kind: 'secure-transmission.audit-export.v1',
      event_count: 1,
      verification: { valid: true },
    });
    await app.close();
  });
});

class ExportStore implements Partial<ControlPlaneStore> {
  public readonly committedAudits: AuditInput[] = [];
  public readonly queries: AuditQuery[] = [];

  public constructor(
    private readonly events: AuditEvent[],
    private readonly chainValid = true,
  ) {}

  async auditedSnapshot<T>(
    input: AuditInput,
    _hmacKey: string,
    operation: (transaction: ControlPlaneStore) => Promise<T>,
  ): Promise<T> {
    try {
      const result = await operation(this as unknown as ControlPlaneStore);
      this.committedAudits.push(input);
      return result;
    } catch (error) {
      if (error instanceof DomainError) throw error;
      throw error;
    }
  }

  async verifyAudit() {
    return {
      valid: this.chainValid,
      complete: true,
      checked_events: this.events.length,
      total_events: this.events.length,
      first_invalid_sequence: this.chainValid ? null : 1,
      head_hash: this.chainValid ? 'b'.repeat(64) : '0'.repeat(64),
    };
  }

  async listAudit(query: AuditQuery): Promise<Page<AuditEvent>> {
    this.queries.push(query);
    const offset = (query.page - 1) * query.page_size;
    return {
      items: this.events.slice(offset, offset + query.page_size),
      total: this.events.length,
      page: query.page,
      page_size: query.page_size,
    };
  }
}

function event(sequence: number): AuditEvent {
  return {
    sequence,
    id: `00000000-0000-4000-8000-${String(sequence).padStart(12, '0')}`,
    occurred_at: `2026-08-09T00:00:0${sequence}.000Z`,
    request_id: `request-${sequence}`,
    actor_type: 'system',
    actor_id: 'device-posture-ingress',
    action: 'device_posture.check_in',
    resource_type: 'device',
    resource_id: '33333333-3333-4333-8333-333333333333',
    result: 'success',
    source_ip: '192.0.2.10',
    details: {},
    previous_hash: sequence === 1 ? '0'.repeat(64) : 'a'.repeat(64),
    event_hash: 'b'.repeat(64),
  };
}
