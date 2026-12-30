import { describe, expect, it } from 'vitest';
import {
  GATEWAY_POLICY_CACHE_SAFETY_MS,
  gatewayPolicyRevalidationDeadline,
  sessionMatchesDeployment,
} from '../src/domain/gateway-policy-revalidation.js';
import type { GatewayPolicyMaterial } from '../src/store/types.js';
import type { Policy } from '../src/types.js';

const evaluatedAt = new Date('2026-07-23T12:34:30.000Z');
const at = (offsetMs: number) => new Date(evaluatedAt.getTime() + offsetMs).toISOString();
const emptyMaterial = (): GatewayPolicyMaterial => ({
  sessions: [],
  identities: [],
  devices: [],
  credentials: [],
  gateway_tokens: [],
  gateway_runtime_states: [],
  applications: [],
  policies: [],
});

function policy(conditions: Policy['conditions'], enabled = true): Policy {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    application_id: '22222222-2222-4222-8222-222222222222',
    name: 'time-window',
    description: '',
    effect: 'deny',
    priority: 100,
    enabled,
    principal_mode: 'ANY_AUTHENTICATED_ON_DEVICE',
    allowed_identity_ids: [],
    allowed_user_groups: [],
    allowed_device_ids: [],
    allowed_device_groups: [],
    allowed_source_zones: [],
    required_posture: null,
    require_mfa: true,
    session_ttl_seconds: 3600,
    conditions,
    version: 1,
    created_at: evaluatedAt.toISOString(),
    updated_at: evaluatedAt.toISOString(),
  };
}

describe('gateway policy revalidation deadline', () => {
  it('never transfers old sessions to a replacement approval or a different application', () => {
    const session = { application_id: 'erp', deployment_change_id: 'approval-one' } as GatewayPolicyMaterial['sessions'][number];
    const app = { id: 'erp', deployment_change_id: 'approval-one' } as GatewayPolicyMaterial['applications'][number];
    expect(sessionMatchesDeployment(session, app)).toBe(true);
    expect(sessionMatchesDeployment(session, { ...app, deployment_change_id: 'approval-two' })).toBe(false);
    expect(sessionMatchesDeployment(session, { ...app, id: 'other' })).toBe(false);
    expect(sessionMatchesDeployment({ ...session, deployment_change_id: null }, app)).toBe(false);
  });

  it('caps an otherwise stable cache entry at sixty seconds', () => {
    expect(gatewayPolicyRevalidationDeadline(
      emptyMaterial(),
      at(3_600_000),
      evaluatedAt,
    )).toBe(evaluatedAt.getTime() + GATEWAY_POLICY_CACHE_SAFETY_MS);
  });

  it('takes the earliest session, certificate, credential, and gateway-token expiry', () => {
    const material = emptyMaterial();
    material.sessions = [{
      authorization_expires_at: at(45_000),
      lease_expires_at: at(35_000),
    } as GatewayPolicyMaterial['sessions'][number]];
    material.devices = [{
      certificate_not_before: at(-60_000),
      certificate_not_after: at(30_000),
    } as GatewayPolicyMaterial['devices'][number]];
    material.credentials = [{
      not_before: at(-60_000),
      not_after: at(25_000),
    } as GatewayPolicyMaterial['credentials'][number]];
    material.gateway_tokens = [{
      expires_at: at(20_000),
    } as GatewayPolicyMaterial['gateway_tokens'][number]];

    expect(gatewayPolicyRevalidationDeadline(
      material,
      at(15_000),
      evaluatedAt,
    )).toBe(evaluatedAt.getTime() + 15_000);
  });

  it('takes the runtime lease expiry and disables shortcuts for stale runtime state', () => {
    const material = emptyMaterial();
    const runtimeState: GatewayPolicyMaterial['gateway_runtime_states'][number] = {
      gateway_id: 'gateway-rack-a-01',
      desired_state: 'active',
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 1,
      maximum_sessions: 100,
      policy_generation: 42,
      policy_epoch: 42,
      firewall_generation: 42,
      service_token_id: '33333333-3333-4333-8333-333333333333',
      last_heartbeat_at: at(-2_000),
      lease_expires_at: at(22_000),
      heartbeat_sequence: 7,
      control_version: 2,
      updated_at: evaluatedAt.toISOString(),
    };
    material.gateway_runtime_states = [runtimeState];

    expect(gatewayPolicyRevalidationDeadline(
      material,
      at(3_600_000),
      evaluatedAt,
    )).toBe(evaluatedAt.getTime() + 22_000);

    material.gateway_runtime_states = [{
      ...runtimeState,
      lease_expires_at: at(-1_000),
    }];
    expect(gatewayPolicyRevalidationDeadline(
      material,
      at(3_600_000),
      evaluatedAt,
    )).toBe(evaluatedAt.getTime());

    material.gateway_runtime_states = [{
      ...runtimeState,
      last_heartbeat_at: at(5_000),
      lease_expires_at: at(25_000),
    }];
    expect(gatewayPolicyRevalidationDeadline(
      material,
      at(3_600_000),
      evaluatedAt,
    )).toBe(evaluatedAt.getTime());

    material.gateway_runtime_states = [{
      ...runtimeState,
      last_heartbeat_at: at(-1_000),
      lease_expires_at: at(-1_000),
    }];
    expect(gatewayPolicyRevalidationDeadline(
      material,
      at(3_600_000),
      evaluatedAt,
    )).toBe(evaluatedAt.getTime());

    for (const patch of [
      { active_sessions: -1 },
      { active_sessions: 101 },
      { active_sessions: 1.5 },
      { maximum_sessions: 0 },
      { maximum_sessions: 100.5 },
    ]) {
      material.gateway_runtime_states = [{
        ...runtimeState,
        ...patch,
      }];
      expect(gatewayPolicyRevalidationDeadline(
        material,
        at(3_600_000),
        evaluatedAt,
      )).toBe(evaluatedAt.getTime());
    }
  });

  it('revalidates at policy not_before and exclusive not_after boundaries', () => {
    const notBeforeMaterial = emptyMaterial();
    notBeforeMaterial.policies = [policy({
      not_before: at(12_000),
      not_after: at(40_000),
    })];
    expect(gatewayPolicyRevalidationDeadline(
      notBeforeMaterial,
      at(3_600_000),
      evaluatedAt,
    )).toBe(evaluatedAt.getTime() + 12_000);

    const notAfterMaterial = emptyMaterial();
    notAfterMaterial.policies = [policy({
      not_before: at(-40_000),
      not_after: at(18_000),
    })];
    expect(gatewayPolicyRevalidationDeadline(
      notAfterMaterial,
      at(3_600_000),
      evaluatedAt,
    )).toBe(evaluatedAt.getTime() + 18_000);
  });

  it('revalidates a day-constrained policy at the next UTC midnight', () => {
    const nearMidnight = new Date('2026-07-23T23:59:30.000Z');
    const material = emptyMaterial();
    material.policies = [policy({ days_of_week_utc: [4] })];
    expect(gatewayPolicyRevalidationDeadline(
      material,
      '2026-07-24T01:00:00.000Z',
      nearMidnight,
    )).toBe(Date.parse('2026-07-24T00:00:00.000Z'));
  });

  it('disables the shortcut immediately for malformed active time data', () => {
    const material = emptyMaterial();
    material.policies = [policy({ not_before: 'not-a-timestamp' })];
    expect(gatewayPolicyRevalidationDeadline(
      material,
      at(3_600_000),
      evaluatedAt,
    )).toBe(evaluatedAt.getTime());
  });

  it('disables the shortcut immediately for malformed stored policy conditions', () => {
    for (const conditions of [
      undefined as any,
      [] as any,
      { not_after: 123 as any },
      { days_of_week_utc: [] },
      { days_of_week_utc: [evaluatedAt.getUTCDay(), 99] as any },
      { days_of_week_utc: [evaluatedAt.getUTCDay(), evaluatedAt.getUTCDay()] },
    ]) {
      const material = emptyMaterial();
      material.policies = [policy(conditions)];
      expect(gatewayPolicyRevalidationDeadline(
        material,
        at(3_600_000),
        evaluatedAt,
      )).toBe(evaluatedAt.getTime());
    }
  });
});
