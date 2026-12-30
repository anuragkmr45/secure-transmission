import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerRegistryRoutes } from '../src/routes/registry.js';
import { PostgresStore } from '../src/store/postgres.js';
import type { ControlPlaneStore, CreateApplicationInput } from '../src/store/types.js';
import type { Application, Principal } from '../src/types.js';

const applicationId = '33333333-3333-4333-8333-333333333333';

describe('canonical application ID commissioning', () => {
  it('accepts a caller-supplied v4 UUID, audits it, and forwards it unchanged to the store', async () => {
    const harness = await routeHarness();
    try {
      const response = await harness.app.inject({
        method: 'POST',
        url: '/applications',
        payload: applicationPayload(applicationId),
      });

      expect(response.statusCode).toBe(201);
      expect(response.json()).toMatchObject({
        id: applicationId,
        listener_protocol: 'tcp',
        listener_port: 443,
        version: 1,
      });
      expect(harness.input()).toMatchObject({
        id: applicationId,
        listener_protocol: 'tcp',
        listener_port: 443,
      });
      expect(harness.auditEvent()).toMatchObject({
        action: 'application.create',
        details: { requested_application_id: applicationId },
      });
    } finally {
      await harness.app.close();
    }
  });

  it('rejects a non-v4 application ID before the audited store mutation', async () => {
    const harness = await routeHarness();
    try {
      const response = await harness.app.inject({
        method: 'POST',
        url: '/applications',
        payload: applicationPayload('33333333-3333-1333-8333-333333333333'),
      });

      expect(response.statusCode).toBe(400);
      expect(harness.input()).toBeNull();
      expect(harness.auditEvent()).toBeNull();
    } finally {
      await harness.app.close();
    }
  });

  it('uses the supplied UUID as the PostgreSQL primary key and fails closed on a duplicate', async () => {
    const input = storeInput(applicationId);
    const calls: Array<{ sql: string; values: readonly unknown[] }> = [];
    let first = true;
    const pool = {
      async query(sql: string, values: readonly unknown[]) {
        calls.push({ sql, values });
        if (!first) return { rows: [] };
        first = false;
        return { rows: [applicationRow(input)] };
      },
    };
    const store = new PostgresStore(pool as never);

    await expect(store.createApplication(input)).resolves.toMatchObject({ id: applicationId });
    expect(calls[0]?.sql).toMatch(/INSERT INTO applications\(id,/u);
    expect(calls[0]?.sql).toMatch(/ON CONFLICT\(id\) DO NOTHING/u);
    expect(calls[0]?.values[0]).toBe(applicationId);

    await expect(store.createApplication(input)).rejects.toMatchObject({
      code: 'APPLICATION_ID_ALREADY_EXISTS',
      statusCode: 409,
    });
    expect(calls[1]?.values[0]).toBe(applicationId);
  });
});

async function routeHarness(): Promise<{
  app: ReturnType<typeof Fastify>;
  input(): CreateApplicationInput | null;
  auditEvent(): Record<string, unknown> | null;
}> {
  let capturedInput: CreateApplicationInput | null = null;
  let capturedAuditEvent: Record<string, unknown> | null = null;
  const store = {
    async createApplication(input: CreateApplicationInput) {
      capturedInput = input;
      return applicationRow(input);
    },
  } as unknown as ControlPlaneStore;
  const audit = {
    async mutateForPrincipal<T>(
      _actor: Principal,
      event: Record<string, unknown>,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ): Promise<T> {
      capturedAuditEvent = event;
      return operation(store);
    },
  } as unknown as AuditService;
  const principal: Principal = {
    auth_type: 'session',
    id: '11111111-1111-4111-8111-111111111111',
    subject: '11111111-1111-4111-8111-111111111111',
    roles: ['admin'],
    permissions: ['applications:write'],
    session_id: '22222222-2222-4222-8222-222222222222',
    authentication_methods: ['pwd', 'totp'],
    mfa_authenticated_at: new Date().toISOString(),
  };
  const guard = {
    require: () => async (request: { principal: Principal | null }) => { request.principal = principal; },
  } as unknown as AuthGuard;
  const app = Fastify({ logger: false });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    if (typeof error === 'object' && error !== null && 'validation' in error) {
      return reply.code(400).send({ error: { code: 'VALIDATION_ERROR' } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR' } });
  });
  await registerRegistryRoutes(app, {
    store,
    audit,
    guard,
    fieldEncryptionKey: 'field-key-with-at-least-thirty-two-bytes',
  });
  return {
    app,
    input: () => capturedInput,
    auditEvent: () => capturedAuditEvent,
  };
}

function applicationPayload(id: string): Record<string, unknown> {
  return {
    id,
    name: 'Inventory',
    fqdn: 'inventory.campus.internal',
    business_owner: 'Operations',
    technical_owner: 'Platform',
    criticality: 'high',
    status: 'draft',
    vip_address: null,
    backends: [],
    tls_mode: 'edge_tls',
    certificate_profile: 'gateway-server',
    logging_profile: 'standard',
    metadata: {},
  };
}

function storeInput(id: string): CreateApplicationInput {
  return {
    id,
    name: 'Inventory',
    fqdn: 'inventory.campus.internal',
    business_owner: 'Operations',
    technical_owner: 'Platform',
    criticality: 'high',
    status: 'draft',
    vip_address: null,
    listener_protocol: 'tcp',
    listener_port: 443,
    backends: [],
    tls_mode: 'edge_tls',
    certificate_profile: 'gateway-server',
    logging_profile: 'standard',
    metadata: {},
  };
}

function applicationRow(input: CreateApplicationInput): Application {
  const timestamp = '2026-07-27T00:00:00.000Z';
  return {
    ...input,
    id: input.id ?? applicationId,
    version: 1,
    created_at: timestamp,
    updated_at: timestamp,
  };
}
