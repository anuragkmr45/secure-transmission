import Fastify from 'fastify';
import { afterEach, describe, expect, it } from 'vitest';
import type { AuditService } from '../src/audit/service.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerRegistryRoutes } from '../src/routes/registry.js';
import type { ControlPlaneStore, CreateChangeRequestInput, CreatePolicyInput, ReplacePolicyInput } from '../src/store/types.js';
import type { Application, ChangeRequest, Policy, Principal } from '../src/types.js';

const applicationId = '33333333-3333-4333-8333-333333333333';
const policyId = '44444444-4444-4444-8444-444444444444';
const changeId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const now = new Date().toISOString();

const application: Application = {
  id: applicationId, name: 'ERP', fqdn: 'erp.campus.internal', business_owner: 'Finance', technical_owner: 'ERP Team',
  criticality: 'high', status: 'published', vip_address: '10.40.61.10', listener_protocol: 'tcp', listener_port: 443,
  backends: [], tls_mode: 'edge_tls',
  certificate_profile: 'server_tls', logging_profile: 'full', metadata: {}, version: 4, created_at: now, updated_at: now,
};

const policy: Policy = {
  id: policyId, application_id: applicationId, name: 'finance-managed', description: 'Finance access', effect: 'allow', priority: 100,
  enabled: true, principal_mode: 'SELECTED_GROUPS', allowed_identity_ids: [], allowed_user_groups: ['Finance'],
  allowed_device_ids: [], allowed_device_groups: ['Managed-Laptops'],
  allowed_source_zones: ['office_clients'], required_posture: 'compliant', require_mfa: true, session_ttl_seconds: 3600,
  conditions: {}, version: 2, created_at: now, updated_at: now,
};

const change: ChangeRequest = {
  id: changeId, title: 'Disable ERP policy', description: 'Approved maintenance control', resource_type: 'policy', resource_id: policyId,
  external_change_id: 'CHG-2026-0002', evidence_sha256: 'b'.repeat(64),
  proposed_change: { expected_version: policy.version, enabled: false }, rollback_plan: { enabled: true }, status: 'approved',
  requested_by: '11111111-1111-4111-8111-111111111111', approved_by: '22222222-2222-4222-8222-222222222222',
  approval_comment: 'approved', implementation_start: new Date(Date.now() - 60_000).toISOString(),
  implementation_end: new Date(Date.now() + 60_000).toISOString(), version: 3, created_at: now, updated_at: now,
};

const sessionPrincipal: Principal = {
  auth_type: 'session', id: '77777777-7777-4777-8777-777777777777', subject: '77777777-7777-4777-8777-777777777777',
  roles: ['security_admin'], permissions: [], session_id: '88888888-8888-4888-8888-888888888888',
  authentication_methods: ['pwd', 'totp'], mfa_authenticated_at: now,
};

async function policyApp(
  principal: Principal,
  applicableChange: ChangeRequest = change,
  lockedApplication: Application = application,
) {
  const operations: string[] = [];
  let mutationCount = 0;
  let createdChangeInput: CreateChangeRequestInput | null = null;
  const store = {
    getPolicy: async () => policy,
    getApplication: async () => application,
    lockApplications: async () => {
      operations.push('lock-application');
      return [lockedApplication];
    },
    getChangeRequest: async () => applicableChange,
    transitionChangeRequest: async () => {
      operations.push('consume-change-request');
      return { ...applicableChange, status: 'applied' as const, version: applicableChange.version + 1 };
    },
    createPolicy: async (input: CreatePolicyInput) => {
      operations.push('create-policy');
      return { ...policy, ...input, version: 1 };
    },
    replacePolicy: async (_id: string, input: ReplacePolicyInput) => {
      operations.push('update-policy');
      return { ...policy, ...input, enabled: input.enabled, version: policy.version + 1 };
    },
    createChangeRequest: async (input: CreateChangeRequestInput) => {
      createdChangeInput = input;
      return {
        id: changeId, ...input, status: 'draft' as const, approved_by: null, approval_comment: null,
        version: 1, created_at: now, updated_at: now,
      };
    },
  } as unknown as ControlPlaneStore;
  const audit = {
    mutateForPrincipal: async <T>(_actor: Principal, _input: unknown, operation: (transaction: ControlPlaneStore) => Promise<T>) => {
      mutationCount += 1;
      return operation(store);
    },
  } as unknown as AuditService;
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
    return reply.code(500).send({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error' } });
  });
  await registerRegistryRoutes(app, {
    store,
    audit,
    guard,
    fieldEncryptionKey: 'field-key-with-at-least-thirty-two-bytes',
  });
  return { app, operations, mutationCount: () => mutationCount, createdChangeInput: () => createdChangeInput };
}

const openApps: Array<ReturnType<typeof Fastify>> = [];
afterEach(async () => Promise.all(openApps.splice(0).map((app) => app.close())));

describe('controlled live-policy updates', () => {
  it('does not permit generic routes to claim a resource change was applied', async () => {
    const fixture = await policyApp(sessionPrincipal); openApps.push(fixture.app);
    const response = await fixture.app.inject({
      method: 'POST', url: `/change-requests/${changeId}/transition`,
      payload: { expected_version: change.version, status: 'applied', approval_comment: 'not an atomic resource operation' },
    });
    expect(response.statusCode).toBe(400);
    expect(fixture.mutationCount()).toBe(0);
  });

  it('preserves JSON primitive types when accepting a policy change request', async () => {
    const fixture = await policyApp(sessionPrincipal); openApps.push(fixture.app);
    const starts = new Date(Date.now() - 60_000).toISOString();
    const ends = new Date(Date.now() + 60_000).toISOString();
    const response = await fixture.app.inject({
      method: 'POST', url: '/change-requests',
      payload: {
        title: 'Disable ERP policy', description: 'Preserve exact JSON patch types', resource_type: 'policy', resource_id: policyId,
        external_change_id: 'CHG-2026-0003', evidence_sha256: 'c'.repeat(64),
        proposed_change: { expected_version: policy.version, enabled: false, priority: 7, note: 'false', nested: { flag: true } },
        rollback_plan: { enabled: true, priority: 100 }, implementation_start: starts, implementation_end: ends,
      },
    });
    expect(response.statusCode).toBe(201);
    expect(fixture.createdChangeInput()).toMatchObject({
      proposed_change: { expected_version: policy.version, enabled: false, priority: 7, note: 'false', nested: { flag: true } },
      rollback_plan: { enabled: true, priority: 100 },
    });
    expect(response.json().proposed_change).toEqual({ expected_version: policy.version, enabled: false, priority: 7, note: 'false', nested: { flag: true } });
  });

  it('consumes an exact policy change request with the update in one audited mutation', async () => {
    const fixture = await policyApp(sessionPrincipal); openApps.push(fixture.app);
    const response = await fixture.app.inject({
      method: 'PATCH', url: `/policies/${policyId}`,
      payload: { expected_version: policy.version, change_request_id: changeId, enabled: false },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({ id: policyId, enabled: false, version: policy.version + 1 });
    expect(fixture.mutationCount()).toBe(1);
    expect(fixture.operations).toEqual(['lock-application', 'consume-change-request', 'update-policy']);
  });

  it('adds a new live firewall policy through an exact approved application change', async () => {
    const newPolicy = {
      application_id: applicationId,
      name: 'restricted-device-policy',
      description: 'Exact device access',
      effect: 'allow' as const,
      priority: 75,
      enabled: true,
      principal_mode: 'ANY_AUTHENTICATED_ON_DEVICE' as const,
      allowed_identity_ids: [],
      allowed_user_groups: [],
      allowed_device_ids: ['99999999-9999-4999-8999-999999999999'],
      allowed_device_groups: [],
      allowed_source_zones: ['demo-tunnel'],
      required_posture: 'compliant' as const,
      require_mfa: true,
      session_ttl_seconds: 600,
      conditions: {},
    };
    const createChange: ChangeRequest = {
      ...change,
      resource_type: 'application',
      resource_id: applicationId,
      proposed_change: { expected_version: application.version, create_policy: newPolicy },
    };
    const fixture = await policyApp(sessionPrincipal, createChange); openApps.push(fixture.app);
    const response = await fixture.app.inject({
      method: 'POST',
      url: '/policies',
      payload: { ...newPolicy, change_request_id: changeId },
    });
    expect(response.statusCode).toBe(201);
    expect(response.json()).toMatchObject({ name: newPolicy.name, enabled: true });
    expect(fixture.operations).toEqual(['lock-application', 'consume-change-request', 'create-policy']);
    expect(fixture.mutationCount()).toBe(1);
  });

  it('rejects an approved live policy creation if the application version changes before the lock', async () => {
    const newPolicy = {
      application_id: applicationId,
      name: 'stale-policy',
      description: 'Must not apply to a newer application revision',
      effect: 'deny' as const,
      priority: 500,
      enabled: true,
      principal_mode: 'ANY_AUTHENTICATED_ON_DEVICE' as const,
      allowed_identity_ids: [], allowed_user_groups: [], allowed_device_ids: [],
      allowed_device_groups: [], allowed_source_zones: [], required_posture: null,
      require_mfa: false, session_ttl_seconds: 600, conditions: {},
    };
    const approvedChange: ChangeRequest = {
      ...change,
      resource_type: 'application',
      resource_id: applicationId,
      proposed_change: { expected_version: application.version, create_policy: newPolicy },
    };
    const fixture = await policyApp(
      sessionPrincipal,
      approvedChange,
      { ...application, version: application.version + 1 },
    );
    openApps.push(fixture.app);
    const response = await fixture.app.inject({
      method: 'POST', url: '/policies', payload: { ...newPolicy, change_request_id: changeId },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('APPROVED_CHANGE_REQUIRED');
    expect(fixture.operations).toEqual(['lock-application']);
  });

  it('blocks a live-policy edit without its approved change request', async () => {
    const fixture = await policyApp(sessionPrincipal); openApps.push(fixture.app);
    const response = await fixture.app.inject({
      method: 'PATCH', url: `/policies/${policyId}`, payload: { expected_version: policy.version, enabled: false },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('APPROVED_CHANGE_REQUIRED');
    expect(fixture.mutationCount()).toBe(0);
  });

  it('rejects service-token execution even when the change request is approved', async () => {
    const { session_id: _sessionId, ...principalFields } = sessionPrincipal;
    const fixture = await policyApp({ ...principalFields, auth_type: 'service' }); openApps.push(fixture.app);
    const response = await fixture.app.inject({
      method: 'PATCH', url: `/policies/${policyId}`,
      payload: { expected_version: policy.version, change_request_id: changeId, enabled: false },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('HUMAN_APPROVAL_REQUIRED');
    expect(fixture.mutationCount()).toBe(0);
  });
});
