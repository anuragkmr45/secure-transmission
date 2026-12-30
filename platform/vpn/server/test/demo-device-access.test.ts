import { describe, expect, it } from 'vitest';
import {
  applyDemoDeviceAccessChange,
  evaluateDemoDeviceAccess,
  nextDemoUserScope,
  sameStringSet,
  validateDemoDeviceAllowlistPolicy,
} from '../src/domain/demo-device-access.js';
import type { Application, Device, Identity, Policy } from '../src/types.js';

const basePolicy: Policy = {
  id: '11111111-1111-4111-8111-111111111111',
  application_id: '22222222-2222-4222-8222-222222222222',
  name: 'Demo tunnel registered-device allowlist',
  description: 'demo',
  effect: 'allow',
  priority: 100,
  enabled: true,
  principal_mode: 'SELECTED_IDENTITIES',
  allowed_identity_ids: ['33333333-3333-4333-8333-333333333333'],
  allowed_user_groups: [],
  allowed_device_ids: ['55555555-5555-4555-8555-555555555555'],
  allowed_device_groups: [],
  allowed_source_zones: ['demo-tunnel'],
  required_posture: 'compliant',
  require_mfa: true,
  session_ttl_seconds: 300,
  conditions: {},
  version: 1,
  created_at: '2026-07-23T00:00:00.000Z',
  updated_at: '2026-07-23T00:00:00.000Z',
};
const identity: Identity = {
  id: '33333333-3333-4333-8333-333333333333',
  username: 'demo.admin',
  display_name: 'Demo Admin',
  kind: 'user',
  status: 'active',
  groups: [],
  roles: ['security_admin'],
  attributes: {},
  version: 1,
  created_at: '2026-07-23T00:00:00.000Z',
  updated_at: '2026-07-23T00:00:00.000Z',
};
const device: Device = {
  id: '55555555-5555-4555-8555-555555555555',
  external_id: 'demo-device-01',
  hostname: 'demo-device-01.test',
  serial_number: 'DEMO-01',
  owner_identity_id: identity.id,
  device_group: 'Managed',
  certificate_serial: 'AABBCC',
  certificate_status: 'valid',
  certificate_not_before: '2026-07-22T00:00:00.000Z',
  certificate_not_after: '2036-07-24T00:00:00.000Z',
  certificate_revoked_at: null,
  posture_state: 'compliant',
  status: 'active',
  attributes: {},
  last_seen_at: '2026-07-23T00:00:00.000Z',
  version: 1,
  created_at: '2026-07-23T00:00:00.000Z',
  updated_at: '2026-07-23T00:00:00.000Z',
};
const application: Application = {
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Restricted Secure Tunnel Demo',
  fqdn: 'restricted-app.campus.internal',
  business_owner: 'Demo Owner',
  technical_owner: 'Demo Operator',
  criticality: 'medium',
  status: 'published',
  vip_address: '10.80.0.10',
  listener_protocol: 'tcp',
  listener_port: 9443,
  backends: [{ name: 'demo-app', host: '10.81.0.10', port: 8444, protocol: 'https', health_check_path: '/' }],
  tls_mode: 'reencrypt',
  certificate_profile: 'demo',
  logging_profile: 'full',
  metadata: {},
  version: 1,
  created_at: '2026-07-23T00:00:00.000Z',
  updated_at: '2026-07-23T00:00:00.000Z',
};

describe('demo exact-device access helper', () => {
  it('grants and revokes exact device ids idempotently', () => {
    const target = '44444444-4444-4444-8444-444444444444';
    const grant = applyDemoDeviceAccessChange(basePolicy, target, 'grant');
    expect(grant).toEqual({
      changed: true,
      before: ['55555555-5555-4555-8555-555555555555'],
      after: [target, '55555555-5555-4555-8555-555555555555'],
    });

    const secondGrant = applyDemoDeviceAccessChange(
      { ...basePolicy, allowed_device_ids: grant.after },
      target,
      'grant',
    );
    expect(secondGrant.changed).toBe(false);

    const revoke = applyDemoDeviceAccessChange(
      { ...basePolicy, allowed_device_ids: grant.after },
      target,
      'revoke',
    );
    expect(revoke.after).toEqual(['55555555-5555-4555-8555-555555555555']);
  });

  it('rejects ambiguous demo policies that could still allow the device via group', () => {
    expect(() => validateDemoDeviceAllowlistPolicy({
      ...basePolicy,
      allowed_device_groups: ['Managed-Laptops'],
    })).toThrow(/device-group selectors/u);
  });

  it('rejects demo policies that are not tunnel-bound, MFA-required, and posture-required', () => {
    expect(() => validateDemoDeviceAllowlistPolicy({
      ...basePolicy,
      allowed_source_zones: ['office_clients'],
    })).toThrow(/demo tunnel source zone/u);
    expect(() => validateDemoDeviceAllowlistPolicy({
      ...basePolicy,
      allowed_source_zones: ['demo-tunnel', 'office_clients'],
    })).toThrow(/demo tunnel source zone/u);
    expect(() => validateDemoDeviceAllowlistPolicy({
      ...basePolicy,
      required_posture: null,
    })).toThrow(/compliant device posture/u);
    expect(() => validateDemoDeviceAllowlistPolicy({
      ...basePolicy,
      require_mfa: false,
    })).toThrow(/must require MFA/u);
  });

  it('switches demo user scope between any authenticated user and one exact identity', () => {
    expect(nextDemoUserScope(basePolicy, 'any_authenticated_on_device', null)).toEqual({
      principal_mode: 'ANY_AUTHENTICATED_ON_DEVICE',
      allowed_identity_ids: [],
      allowed_user_groups: [],
    });
    expect(nextDemoUserScope(basePolicy, 'selected_identity', identity.id)).toEqual({
      principal_mode: 'SELECTED_IDENTITIES',
      allowed_identity_ids: [identity.id],
      allowed_user_groups: [],
    });
    expect(() => nextDemoUserScope({
      ...basePolicy,
      allowed_user_groups: ['Finance'],
    }, 'any_authenticated_on_device', null)).toThrow(/user-group selectors/u);
    expect(sameStringSet(['b', 'a'], ['a', 'b'])).toBe(true);
    expect(sameStringSet(['a'], ['a', 'b'])).toBe(false);
  });

  it('evaluates the same demo allowlist result the gateway policy decision uses', () => {
    expect(evaluateDemoDeviceAccess({
      identity,
      device,
      application,
      policies: [basePolicy],
    })).toMatchObject({ decision: 'allow', reason: 'policy_matched' });

    const revoked = applyDemoDeviceAccessChange(basePolicy, device.id, 'revoke');
    expect(evaluateDemoDeviceAccess({
      identity,
      device,
      application,
      policies: [{ ...basePolicy, allowed_device_ids: revoked.after }],
    })).toMatchObject({ decision: 'deny', reason: 'no_matching_allow_policy' });
  });
});
