import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import type { AppConfig } from '../src/config.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerIntegrationRoutes } from '../src/routes/integrations.js';
import type { ControlPlaneStore } from '../src/store/types.js';
import type { Principal } from '../src/types.js';

const principal: Principal = {
  auth_type: 'session',
  id: '11111111-1111-4111-8111-111111111111',
  subject: '11111111-1111-4111-8111-111111111111',
  roles: [],
  permissions: [],
  session_id: '22222222-2222-4222-8222-222222222222',
  auth_epoch: 1,
  authentication_methods: ['pwd', 'totp'],
  authenticated_at: new Date().toISOString(),
  mfa_authenticated_at: new Date().toISOString(),
};

async function fixture() {
  const app = Fastify({ logger: false });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) {
      return reply.code(error.statusCode).send({ error: { code: error.code, message: error.message } });
    }
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: String(error) } });
  });
  let credentialLookups = 0;
  const store = {
    findDeviceTunnelCredentialByThumbprint: async () => {
      credentialLookups += 1;
      return null;
    },
  } as unknown as ControlPlaneStore;
  const guard = {
    authenticate: async (request: { principal: Principal | null }) => { request.principal = principal; },
    require: () => async (request: { principal: Principal | null }) => { request.principal = principal; },
  } as unknown as AuthGuard;
  const config = {
    tunnelBroker: {
      trustMtlsProxyHeaders: true,
      mtlsProxyCidrs: ['127.0.0.1/32'],
      sourceZone: 'demo-tunnel',
    },
  } as unknown as AppConfig;
  // These tests exercise only authenticated catalog reads; no integration
  // mutation reaches the audit dependency.
  const audit = {} as AuditService;
  await registerIntegrationRoutes(app, { config, store, audit, guard });
  return { app, credentialLookups: () => credentialLookups };
}

describe('mTLS-bound client catalog', () => {
  it('rejects a caller-supplied device identifier before policy evaluation', async () => {
    const value = await fixture();
    const response = await value.app.inject({
      method: 'GET',
      url: '/client/applications?device_id=33333333-3333-4333-8333-333333333333',
    });
    expect(response.statusCode).toBe(400);
    expect(response.json().error.code).toBe('CALLER_DEVICE_CONTEXT_REJECTED');
    expect(value.credentialLookups()).toBe(0);
    await value.app.close();
  });

  it('does not accept a legacy thumbprint header as device identity', async () => {
    const value = await fixture();
    const response = await value.app.inject({
      method: 'GET',
      url: '/client/applications',
      headers: { 'x-st-client-cert-sha256': 'a'.repeat(64) },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_REQUIRED');
    expect(value.credentialLookups()).toBe(0);
    await value.app.close();
  });
});
