import { DomainError } from '../errors.js';
import { evaluatePolicy, type PolicyDecision } from './policy.js';
import type { Application, Device, Identity, Policy } from '../types.js';

export type DemoDeviceAccessAction = 'grant' | 'revoke';
export type DemoUserScope = 'any_authenticated_on_device' | 'selected_identity';
const DEMO_TUNNEL_SOURCE_ZONE = 'demo-tunnel';

export interface DemoDeviceAccessResult {
  changed: boolean;
  before: string[];
  after: string[];
}

export interface DemoDeviceAccessDecisionInput {
  identity: Identity | null;
  device: Device | null;
  application: Application | null;
  policies: Policy[];
}

export function evaluateDemoDeviceAccess(input: DemoDeviceAccessDecisionInput): PolicyDecision {
  return evaluatePolicy({
    identity: input.identity,
    device: input.device,
    application: input.application,
    policies: input.policies,
    source_zone: 'demo-tunnel',
    posture_state: input.device?.posture_state ?? 'unknown',
    certificate_serial: input.device?.certificate_serial ?? '',
    mfa: true,
  });
}

export function applyDemoDeviceAccessChange(
  policy: Policy,
  deviceId: string,
  action: DemoDeviceAccessAction,
): DemoDeviceAccessResult {
  validateDemoDeviceAllowlistPolicy(policy);
  const before = uniqueSorted(policy.allowed_device_ids);
  const selected = new Set(before);
  if (action === 'grant') {
    selected.add(deviceId);
  } else {
    selected.delete(deviceId);
  }
  const after = uniqueSorted([...selected]);
  return {
    changed: before.length !== after.length || before.some((value, index) => value !== after[index]),
    before,
    after,
  };
}

export function validateDemoDeviceAllowlistPolicy(policy: Policy): void {
  if (policy.effect !== 'allow') {
    throw new DomainError(
      'DEMO_POLICY_NOT_ALLOWLIST',
      'The selected demo policy is not an allow policy.',
      422,
    );
  }
  if (!policy.enabled) {
    throw new DomainError(
      'DEMO_POLICY_DISABLED',
      'The selected demo policy is disabled.',
      422,
    );
  }
  if (policy.allowed_device_groups.length > 0) {
    throw new DomainError(
      'DEMO_POLICY_HAS_DEVICE_GROUP_SELECTOR',
      'The selected demo policy contains device-group selectors; exact device grant/revoke would be ambiguous.',
      422,
    );
  }
  if (policy.allowed_source_zones.length !== 1 || policy.allowed_source_zones[0] !== DEMO_TUNNEL_SOURCE_ZONE) {
    throw new DomainError(
      'DEMO_POLICY_NOT_TUNNEL_BOUND',
      'The selected demo policy must be bound only to the demo tunnel source zone.',
      422,
    );
  }
  if (policy.required_posture !== 'compliant') {
    throw new DomainError(
      'DEMO_POLICY_REQUIRES_COMPLIANT_POSTURE',
      'The selected demo policy must require compliant device posture.',
      422,
    );
  }
  if (!policy.require_mfa) {
    throw new DomainError(
      'DEMO_POLICY_REQUIRES_MFA',
      'The selected demo policy must require MFA.',
      422,
    );
  }
}

export function nextDemoUserScope(
  policy: Policy,
  userScope: DemoUserScope,
  identityId: string | null,
): Pick<Policy, 'principal_mode' | 'allowed_identity_ids' | 'allowed_user_groups'> {
  if (policy.allowed_user_groups.length > 0) {
    throw new DomainError(
      'DEMO_POLICY_HAS_USER_GROUP_SELECTOR',
      'The selected demo policy contains user-group selectors; demo user-scope switching would be ambiguous.',
      422,
    );
  }
  if (userScope === 'any_authenticated_on_device') {
    return {
      principal_mode: 'ANY_AUTHENTICATED_ON_DEVICE',
      allowed_identity_ids: [],
      allowed_user_groups: [],
    };
  }
  if (!identityId) {
    throw new DomainError('IDENTITY_ID_REQUIRED', 'identity_id is required for selected user scope.', 400);
  }
  return {
    principal_mode: 'SELECTED_IDENTITIES',
    allowed_identity_ids: [identityId],
    allowed_user_groups: [],
  };
}

export function sameStringSet(left: readonly string[], right: readonly string[]): boolean {
  if (left.length !== right.length) return false;
  const values = new Set(left);
  return right.every((value) => values.has(value));
}

function uniqueSorted(values: readonly string[]): string[] {
  return [...new Set(values)].sort();
}
