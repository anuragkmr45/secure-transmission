import { Type } from '@sinclair/typebox';
import { createHash } from 'node:crypto';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { MAX_AUDIT_EXPORT_BYTES, type AuditService } from '../audit/service.js';
import { DomainError } from '../errors.js';
import type { AuthGuard } from '../http/auth-guard.js';
import { pageRequest, type PageQuery } from '../schemas.js';
import type { Principal } from '../types.js';

const AuditQuerySchema = Type.Object({
  page: Type.Optional(Type.Integer({ minimum: 1, default: 1 })),
  page_size: Type.Optional(Type.Integer({ minimum: 1, maximum: 100, default: 25 })),
  search: Type.Optional(Type.String({ minLength: 1, maxLength: 100 })),
  actor_id: Type.Optional(Type.String({ minLength: 1, maxLength: 200 })),
  action: Type.Optional(Type.String({ minLength: 1, maxLength: 200 })),
  resource_type: Type.Optional(Type.String({ minLength: 1, maxLength: 100 })),
}, { additionalProperties: false });

interface AuditQuery extends PageQuery { actor_id?: string; action?: string; resource_type?: string }
const AuditExportQuerySchema = Type.Object({
  actor_id: Type.Optional(Type.String({ minLength: 1, maxLength: 200 })),
  action: Type.Optional(Type.String({ minLength: 1, maxLength: 200 })),
  resource_type: Type.Optional(Type.String({ minLength: 1, maxLength: 100 })),
  search: Type.Optional(Type.String({ minLength: 1, maxLength: 100 })),
}, { additionalProperties: false });
interface AuditExportQuery {
  actor_id?: string;
  action?: string;
  resource_type?: string;
  search?: string;
}
interface Dependencies { audit: AuditService; guard: AuthGuard }

export async function registerAuditRoutes(app: FastifyInstance, deps: Dependencies): Promise<void> {
  app.get<{ Querystring: AuditQuery }>('/audit-events', {
    preHandler: deps.guard.require('audit:read'), schema: { querystring: AuditQuerySchema },
  }, (request) => {
    const base = pageRequest(request.query);
    return deps.audit.list({
      ...base,
      ...(request.query.actor_id ? { actor_id: request.query.actor_id } : {}),
      ...(request.query.action ? { action: request.query.action } : {}),
      ...(request.query.resource_type ? { resource_type: request.query.resource_type } : {}),
    });
  });

  app.get('/audit-events/verify', {
    preHandler: deps.guard.require('audit:read'), config: { rateLimit: { max: 2, timeWindow: '1 minute' } },
  }, () => deps.audit.verify(10_000));

  app.get<{ Querystring: AuditExportQuery }>('/audit-events/export', {
    preHandler: deps.guard.require('audit:read'),
    schema: { querystring: AuditExportQuerySchema },
    config: { rateLimit: { max: 2, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    const principal = requirePrincipal(request);
    const filters = {
      ...(request.query.actor_id ? { actor_id: request.query.actor_id } : {}),
      ...(request.query.action ? { action: request.query.action } : {}),
      ...(request.query.resource_type ? { resource_type: request.query.resource_type } : {}),
      ...(request.query.search ? { search: request.query.search } : {}),
    };
    const snapshot = await deps.audit.exportForPrincipal(principal, {
      action: 'audit.export',
      resource_type: 'audit_event',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        actor_filter_present: request.query.actor_id !== undefined,
        action_filter_present: request.query.action !== undefined,
        resource_type_filter_present: request.query.resource_type !== undefined,
        search_filter_present: request.query.search !== undefined,
      },
    }, filters);
    if (snapshot.ndjson.byteLength > MAX_AUDIT_EXPORT_BYTES) {
      throw new DomainError(
        'AUDIT_EXPORT_TOO_LARGE',
        'Audit export exceeds the 64 MiB serialized safety limit; narrow the filters',
        413,
      );
    }
    const digest = createHash('sha256').update(snapshot.ndjson).digest();
    const timestamp = snapshot.generated_at.replaceAll(/[-:.]/gu, '');
    return reply
      .header('content-type', 'application/x-ndjson; charset=utf-8')
      .header('content-disposition', `attachment; filename="secure-transmission-audit-${timestamp}.jsonl"`)
      .header('content-digest', `sha-256=:${digest.toString('base64')}:`)
      .header('x-content-sha256', digest.toString('hex'))
      .send(snapshot.ndjson);
  });
}

function requirePrincipal(request: FastifyRequest): Principal {
  if (!request.principal) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
  return request.principal;
}
