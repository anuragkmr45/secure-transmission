import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import {
  hasCompletePublishedApplicationManifest,
  validatePublishedApplicationManifest,
} from '../src/domain/application-manifest.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerRegistryRoutes } from '../src/routes/registry.js';
import type { ControlPlaneStore } from '../src/store/types.js';
import type { Application, Principal } from '../src/types.js';

const manifest: Pick<Application, 'status' | 'vip_address' | 'listener_protocol' | 'listener_port' | 'backends' | 'tls_mode'> = {
  status: 'published',
  vip_address: '10.40.61.10',
  listener_protocol: 'tcp',
  listener_port: 8443,
  backends: [{ name: 'erp01', host: '10.20.40.21', port: 8080, protocol: 'http' }],
  tls_mode: 'edge_tls',
};

async function publicationApp(application: Application) {
  let mutationCount = 0;
  const store = {
    getApplication: async () => application,
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(
      _actor: Principal,
      _input: unknown,
      operation: (transaction: ControlPlaneStore) => Promise<T>,
    ) => {
      mutationCount += 1;
      return operation(store);
    },
  } as unknown as AuditService;
  const principal: Principal = {
    auth_type: 'session',
    id: '11111111-1111-4111-8111-111111111111',
    subject: '11111111-1111-4111-8111-111111111111',
    roles: ['admin'],
    permissions: [],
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
  return { app, mutationCount: () => mutationCount };
}

describe('published application listener manifest', () => {
  it('accepts a complete IPv4 frontend manifest with an explicit non-default TCP port', () => {
    expect(() => validatePublishedApplicationManifest(manifest)).not.toThrow();
    expect(hasCompletePublishedApplicationManifest(manifest)).toBe(true);
  });

  it.each([
    [{ vip_address: null }, /site-routable unicast IPv4 VIP/u],
    [{ vip_address: '2001:db8::10' }, /site-routable unicast IPv4 VIP/u],
    [{ vip_address: '127.0.0.1' }, /site-routable unicast IPv4 VIP/u],
    [{ vip_address: '169.254.10.20' }, /site-routable unicast IPv4 VIP/u],
    [{ vip_address: '224.0.0.1' }, /site-routable unicast IPv4 VIP/u],
    [{ listener_port: 0 }, /TCP frontend listener/u],
    [{ listener_port: 65_536 }, /TCP frontend listener/u],
    [{ backends: [] }, /backend target/u],
    [{ backends: [{ name: 'erp01', host: 'erp01.campus.internal', port: 8080, protocol: 'http' as const }] }, /backend targets with site-routable unicast IPv4 addresses/u],
    [{ backends: [{ name: 'erp01', host: '127.0.0.1', port: 8080, protocol: 'http' as const }] }, /backend targets with site-routable unicast IPv4 addresses/u],
    [{ backends: [{ name: 'erp01', host: '10.40.61.10', port: 8080, protocol: 'http' as const }] }, /backend targets that are separate from the protected VIP/u],
    [{ backends: [{ name: 'erp01', host: '10.20.40.21', port: 8080, protocol: 'http' as const }, { name: 'ERP01', host: '10.20.40.22', port: 8080, protocol: 'http' as const }] }, /unique backend target names/u],
    [{ backends: [{ name: 'erp01', host: '10.20.40.21', port: 8080, protocol: 'http' as const }, { name: 'erp02', host: '10.20.40.21', port: 8080, protocol: 'http' as const }] }, /unique backend host\/port\/protocol tuples/u],
    [{ tls_mode: 'reencrypt' }, /HTTPS backend targets for re-encrypt or mTLS modes/u],
    [{ tls_mode: 'mtls' }, /HTTPS backend targets for re-encrypt or mTLS modes/u],
  ] as const)('rejects an incomplete publication atomically: %o', (override, message) => {
    const candidate = { ...manifest, ...override } as typeof manifest;
    let error: unknown;
    try {
      validatePublishedApplicationManifest(candidate);
    } catch (caught) {
      error = caught;
    }
    expect(error).toBeInstanceOf(DomainError);
    expect((error as DomainError).code).toBe('PUBLISHED_APPLICATION_MANIFEST_INVALID');
    expect((error as Error).message).toMatch(message);
    expect(hasCompletePublishedApplicationManifest(candidate)).toBe(false);
  });

  it('does not require a deployable manifest before publication', () => {
    const draft = {
      ...manifest,
      status: 'draft' as const,
      vip_address: null,
      backends: [{ name: 'draft-hostname', host: 'draft-backend.campus.internal', port: 8443, protocol: 'https' as const }],
    };
    expect(() => validatePublishedApplicationManifest(draft)).not.toThrow();
  });

  it('rejects an incomplete approved-to-published transition before any audited write', async () => {
    const timestamp = new Date().toISOString();
    const fixture = await publicationApp({
      id: '33333333-3333-4333-8333-333333333333',
      name: 'Incomplete application',
      fqdn: 'incomplete.campus.internal',
      business_owner: 'Finance',
      technical_owner: 'Platform',
      criticality: 'high',
      status: 'approved',
      vip_address: null,
      listener_protocol: 'tcp',
      listener_port: 443,
      backends: [],
      tls_mode: 'edge_tls',
      certificate_profile: 'server_tls',
      logging_profile: 'full',
      metadata: {},
      version: 4,
      created_at: timestamp,
      updated_at: timestamp,
    });
    const response = await fixture.app.inject({
      method: 'PATCH',
      url: '/applications/33333333-3333-4333-8333-333333333333',
      payload: { expected_version: 4, status: 'published' },
    });
    expect(response.statusCode).toBe(422);
    expect(response.json().error.code).toBe('PUBLISHED_APPLICATION_MANIFEST_INVALID');
    expect(fixture.mutationCount()).toBe(0);
    await fixture.app.close();
  });

  it('rejects unsafe approved-to-published backend targets before any audited write', async () => {
    const timestamp = new Date().toISOString();
    const fixture = await publicationApp({
      id: '33333333-3333-4333-8333-333333333333',
      name: 'Unsafe backend application',
      fqdn: 'unsafe-backend.campus.internal',
      business_owner: 'Finance',
      technical_owner: 'Platform',
      criticality: 'high',
      status: 'approved',
      vip_address: '10.40.61.10',
      listener_protocol: 'tcp',
      listener_port: 443,
      backends: [{ name: 'loopback', host: '127.0.0.1', port: 8080, protocol: 'http' }],
      tls_mode: 'edge_tls',
      certificate_profile: 'server_tls',
      logging_profile: 'full',
      metadata: {},
      version: 4,
      created_at: timestamp,
      updated_at: timestamp,
    });
    const response = await fixture.app.inject({
      method: 'PATCH',
      url: '/applications/33333333-3333-4333-8333-333333333333',
      payload: { expected_version: 4, status: 'published' },
    });
    expect(response.statusCode).toBe(422);
    expect(response.json().error.message).toMatch(/backend targets with site-routable unicast IPv4 addresses/u);
    expect(fixture.mutationCount()).toBe(0);
    await fixture.app.close();
  });
});
