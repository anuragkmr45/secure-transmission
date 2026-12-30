import { describe, expect, it } from 'vitest';
import { evaluatePolicy, validatePolicyForWrite } from '../src/domain/policy.js';
import { DomainError } from '../src/errors.js';
import { normalizeCreatePolicyBody } from '../src/routes/registry.js';
import type { Application, Device, Identity, Policy } from '../src/types.js';

const now = new Date('2026-07-13T12:00:00.000Z');
const identity: Identity = {
  id: '11111111-1111-4111-8111-111111111111', username: 'finance.user', display_name: 'Finance User', kind: 'user', status: 'active',
  groups: ['Finance'], roles: [], attributes: {}, version: 1, created_at: now.toISOString(), updated_at: now.toISOString(),
};
const device: Device = {
  id: '22222222-2222-4222-8222-222222222222', external_id: 'FIN-LAP-014', hostname: 'fin-lap-014', serial_number: 'ABC123',
  owner_identity_id: identity.id, device_group: 'Managed-Laptops', certificate_serial: '42:A9:91', certificate_status: 'valid',
  certificate_not_before: '2026-01-01T00:00:00.000Z', certificate_not_after: '2027-01-01T00:00:00.000Z', certificate_revoked_at: null,
  posture_state: 'compliant', status: 'active', attributes: {}, last_seen_at: now.toISOString(), version: 1,
  created_at: now.toISOString(), updated_at: now.toISOString(),
};
const application: Application = {
  id: '33333333-3333-4333-8333-333333333333', name: 'ERP', fqdn: 'erp.campus.internal', business_owner: 'Finance', technical_owner: 'ERP Team',
  criticality: 'high', status: 'published', vip_address: '10.40.61.10', listener_protocol: 'tcp', listener_port: 443,
  backends: [{ name: 'erp01', host: '10.20.40.21', port: 8080, protocol: 'http' }],
  tls_mode: 'edge_tls', certificate_profile: 'server_tls', logging_profile: 'full', metadata: {}, version: 1,
  created_at: now.toISOString(), updated_at: now.toISOString(),
};
const allow: Policy = {
  id: '44444444-4444-4444-8444-444444444444', application_id: application.id, name: 'finance-managed', description: '', effect: 'allow',
  priority: 100, enabled: true, principal_mode: 'SELECTED_GROUPS', allowed_identity_ids: [], allowed_user_groups: ['Finance'],
  allowed_device_ids: [], allowed_device_groups: ['Managed-Laptops'],
  allowed_source_zones: ['office_clients'], required_posture: 'compliant', require_mfa: true, session_ttl_seconds: 3600,
  conditions: {}, version: 1, created_at: now.toISOString(), updated_at: now.toISOString(),
};

function decide(overrides: Partial<Parameters<typeof evaluatePolicy>[0]> = {}) {
  return evaluatePolicy({
    identity, device, application, policies: [allow], source_zone: 'office_clients', posture_state: 'compliant',
    certificate_serial: '42:A9:91', mfa: true, now, ...overrides,
  });
}

describe('default-deny policy evaluation', () => {
  it('allows only a fully matching published application session', () => {
    expect(decide()).toEqual({ decision: 'allow', reason: 'policy_matched', policy_id: allow.id, session_ttl_seconds: 3600 });
  });

  it('matches equivalent certificate serial encodings from the registry and TLS stack', () => {
    expect(decide({
      device: { ...device, certificate_serial: '00:42:a9:91' },
      certificate_serial: '42A991',
    })).toMatchObject({ decision: 'allow', reason: 'policy_matched' });
    expect(decide({
      device: { ...device, certificate_serial: '42-a9-91' },
      certificate_serial: '00:42:A9:91',
    })).toMatchObject({ decision: 'allow', reason: 'policy_matched' });
  });

  it('treats policy not_after as exclusive and malformed windows as deny', () => {
    expect(decide({
      policies: [{ ...allow, conditions: { not_after: now.toISOString() } }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
    expect(decide({
      policies: [{ ...allow, conditions: { not_before: 'not-a-timestamp' } }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
  });

  it('fails closed when stored device certificate validity windows are malformed', () => {
    expect(decide({
      device: { ...device, certificate_not_before: 'not-a-timestamp' },
    })).toMatchObject({ decision: 'deny', reason: 'certificate_validity_malformed' });
    expect(decide({
      device: { ...device, certificate_not_after: 'not-a-timestamp' },
    })).toMatchObject({ decision: 'deny', reason: 'certificate_validity_malformed' });
  });

  it('fails closed when stored policy conditions are malformed', () => {
    expect(decide({
      policies: [{ ...allow, conditions: undefined as any }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
    expect(decide({
      policies: [{ ...allow, conditions: [] as any }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
    expect(decide({
      policies: [{ ...allow, conditions: { not_before: 123 as any } }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
    expect(decide({
      policies: [{ ...allow, conditions: { days_of_week_utc: [now.getUTCDay(), 99] as any } }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
    expect(decide({
      policies: [{ ...allow, conditions: { days_of_week_utc: [now.getUTCDay(), now.getUTCDay()] } }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
  });

  it.each([
    [{ policies: [] }, 'no_matching_allow_policy'],
    [{ application: { ...application, vip_address: '127.0.0.1' } }, 'application_manifest_invalid'],
    [{ application: { ...application, backends: [{ name: 'erp01', host: 'erp01.campus.internal', port: 8080, protocol: 'http' as const }] } }, 'application_manifest_invalid'],
    [{ application: { ...application, backends: [{ name: 'erp01', host: application.vip_address!, port: 8080, protocol: 'http' as const }] } }, 'application_manifest_invalid'],
    [{ source_zone: 'maintenance' }, 'no_matching_allow_policy'],
    [{ mfa: false }, 'no_matching_allow_policy'],
    [{ certificate_serial: 'DE:AD' }, 'certificate_mismatch'],
    [{ device: { ...device, certificate_status: 'revoked', certificate_revoked_at: now.toISOString() } }, 'certificate_revoked'],
    [{ device: { ...device, certificate_not_after: '2026-07-13T11:59:59.000Z' } }, 'certificate_expired'],
    [{ device: { ...device, certificate_not_before: '2026-07-13T12:00:01.000Z' } }, 'certificate_not_yet_valid'],
  ] as const)('fails closed for %o', (override, reason) => {
    expect(decide(override as any)).toMatchObject({ decision: 'deny', reason });
  });

  it('applies explicit deny before an allow', () => {
    const deny = { ...allow, id: '55555555-5555-4555-8555-555555555555', effect: 'deny' as const, priority: 1 };
    expect(decide({ policies: [allow, deny] })).toMatchObject({ decision: 'deny', reason: 'explicit_deny', policy_id: deny.id });
  });

  it('permits an explicitly broad deny without turning an empty allow into a grant', () => {
    const broadDeny: Policy = {
      ...allow,
      id: '55555555-5555-4555-8555-555555555555',
      effect: 'deny',
      principal_mode: 'ANY_AUTHENTICATED_ON_DEVICE',
      allowed_identity_ids: [],
      allowed_user_groups: [],
      allowed_device_ids: [],
      allowed_device_groups: [],
    };
    expect(decide({ policies: [allow, broadDeny] })).toMatchObject({
      decision: 'deny',
      reason: 'explicit_deny',
      policy_id: broadDeny.id,
    });
    expect(decide({ policies: [{ ...broadDeny, effect: 'allow' }] })).toMatchObject({
      decision: 'deny',
      reason: 'no_matching_allow_policy',
    });
  });

  it('supports an explicit any-authenticated-user mode only with empty user selectors', () => {
    const anyAuthenticated: Policy = {
      ...allow,
      principal_mode: 'ANY_AUTHENTICATED_ON_DEVICE',
      allowed_identity_ids: [],
      allowed_user_groups: [],
    };
    expect(decide({
      identity: { ...identity, id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', groups: [] },
      policies: [anyAuthenticated],
    })).toMatchObject({ decision: 'allow', policy_id: allow.id });
    expect(() => validatePolicyForWrite({ ...anyAuthenticated, allowed_user_groups: ['Finance'] }))
      .toThrowError(/Principal selectors must exactly match principal_mode/u);
  });

  it('matches selected identities by exact ID and never by an unrelated group', () => {
    const selectedIdentity: Policy = {
      ...allow,
      principal_mode: 'SELECTED_IDENTITIES',
      allowed_identity_ids: [identity.id],
      allowed_user_groups: [],
    };
    expect(decide({ policies: [selectedIdentity] })).toMatchObject({ decision: 'allow' });
    expect(decide({
      identity: { ...identity, id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' },
      policies: [selectedIdentity],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
  });

  it('matches selected groups independently of identity IDs', () => {
    expect(decide({ policies: [allow] })).toMatchObject({ decision: 'allow' });
    expect(decide({
      identity: { ...identity, groups: ['Engineering'] },
      policies: [allow],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
  });

  it('uses OR, not AND, for SELECTED_IDENTITIES_OR_GROUPS', () => {
    const selectedEither: Policy = {
      ...allow,
      principal_mode: 'SELECTED_IDENTITIES_OR_GROUPS',
      allowed_identity_ids: [identity.id],
      allowed_user_groups: ['ERP-Admins'],
    };
    expect(decide({ policies: [selectedEither] })).toMatchObject({ decision: 'allow' });
    expect(decide({
      identity: { ...identity, id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', groups: ['ERP-Admins'] },
      policies: [selectedEither],
    })).toMatchObject({ decision: 'allow' });
    expect(decide({
      identity: { ...identity, id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', groups: ['Engineering'] },
      policies: [selectedEither],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
  });

  it('matches exact device IDs or device groups and denies an unselected device', () => {
    const exactDevice: Policy = {
      ...allow,
      allowed_device_ids: [device.id],
      allowed_device_groups: [],
    };
    expect(decide({
      device: { ...device, device_group: 'Unmanaged' },
      policies: [exactDevice],
    })).toMatchObject({ decision: 'allow' });

    const eitherDevice: Policy = {
      ...allow,
      allowed_device_ids: ['aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'],
      allowed_device_groups: ['Managed-Laptops'],
    };
    expect(decide({ policies: [eitherDevice] })).toMatchObject({ decision: 'allow' });
    expect(decide({
      device: { ...device, id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', device_group: 'Unmanaged' },
      policies: [eitherDevice],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
  });

  it('fails closed when a malformed allow policy bypasses write validation', () => {
    expect(decide({
      policies: [{ ...allow, allowed_device_ids: [], allowed_device_groups: [] }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
    expect(decide({
      policies: [{ ...allow, principal_mode: 'SELECTED_GROUPS', allowed_user_groups: [] }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
    expect(decide({
      policies: [{ ...allow, allowed_source_zones: [] }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
  });

  it('rejects dangerously broad allow policies at write time', () => {
    expect(() => validatePolicyForWrite({ ...allow, allowed_device_ids: [], allowed_device_groups: [] })).toThrowError(DomainError);
    expect(() => validatePolicyForWrite({ ...allow, allowed_source_zones: [] })).toThrowError(DomainError);
    expect(() => validatePolicyForWrite({ ...allow, required_posture: null })).toThrowError(DomainError);
  });

  it('rejects malformed policy time conditions at write and signing validation time', () => {
    expect(() => validatePolicyForWrite({
      ...allow,
      conditions: { not_before: 'not-a-timestamp' },
    })).toThrowError(/Policy time conditions must be well-formed finite instants/u);
    expect(() => validatePolicyForWrite({
      ...allow,
      conditions: { not_after: 'not-a-timestamp' },
    })).toThrowError(DomainError);
    expect(() => validatePolicyForWrite({
      ...allow,
      conditions: { not_before: now.toISOString(), not_after: now.toISOString() },
    })).toThrowError(/Policy not_after must be after not_before/u);
    expect(() => validatePolicyForWrite({
      ...allow,
      conditions: { days_of_week_utc: [] },
    })).toThrowError(/days_of_week_utc/u);
    expect(() => validatePolicyForWrite({
      ...allow,
      conditions: { days_of_week_utc: [1, 1] },
    })).toThrowError(/days_of_week_utc/u);
  });

  it.each([
    ['ANY_AUTHENTICATED_ON_DEVICE', [identity.id], []],
    ['ANY_AUTHENTICATED_ON_DEVICE', [], ['Finance']],
    ['SELECTED_IDENTITIES', [], []],
    ['SELECTED_IDENTITIES', [identity.id], ['Finance']],
    ['SELECTED_GROUPS', [], []],
    ['SELECTED_GROUPS', [identity.id], ['Finance']],
    ['SELECTED_IDENTITIES_OR_GROUPS', [identity.id], []],
    ['SELECTED_IDENTITIES_OR_GROUPS', [], ['Finance']],
  ] as const)('rejects incoherent %s selector combinations', (principalMode, identityIds, userGroups) => {
    expect(() => validatePolicyForWrite({
      ...allow,
      principal_mode: principalMode,
      allowed_identity_ids: [...identityIds],
      allowed_user_groups: [...userGroups],
    })).toThrowError(DomainError);
  });
});

describe('legacy create-request compatibility', () => {
  const createBody = {
    application_id: application.id,
    name: 'legacy-policy',
    description: '',
    effect: 'allow' as const,
    priority: 100,
    enabled: true,
    allowed_identity_ids: [] as string[],
    allowed_user_groups: ['Finance'],
    allowed_device_groups: ['Managed-Laptops'],
    allowed_source_zones: ['office_clients'],
    required_posture: 'compliant' as const,
    require_mfa: true,
    session_ttl_seconds: 3600,
    conditions: {},
  };

  it('derives only unambiguous legacy modes and defaults the new device list', () => {
    expect(normalizeCreatePolicyBody(createBody)).toMatchObject({
      principal_mode: 'SELECTED_GROUPS',
      allowed_device_ids: [],
    });
    expect(normalizeCreatePolicyBody({
      ...createBody,
      allowed_identity_ids: [identity.id],
      allowed_user_groups: [],
    })).toMatchObject({ principal_mode: 'SELECTED_IDENTITIES' });
    expect(normalizeCreatePolicyBody({
      ...createBody,
      effect: 'deny',
      allowed_user_groups: [],
    })).toMatchObject({ principal_mode: 'ANY_AUTHENTICATED_ON_DEVICE' });
  });

  it('requires an explicit mode when inference could change access semantics', () => {
    expect(() => normalizeCreatePolicyBody({
      ...createBody,
      allowed_identity_ids: [identity.id],
    })).toThrowError(/legacy AND semantics cannot be safely inferred/u);
    expect(() => normalizeCreatePolicyBody({
      ...createBody,
      allowed_user_groups: [],
    })).toThrowError(/must explicitly be ANY_AUTHENTICATED_ON_DEVICE/u);
  });
});
