import { DomainError } from '../errors.js';
import { hasCompletePublishedApplicationManifest } from './application-manifest.js';
import { normalizeCertificateSerialNumber } from './certificate-serial.js';
import type { Application, Device, Identity, Policy } from '../types.js';

export interface PolicyDecisionInput {
  identity: Identity | null;
  device: Device | null;
  application: Application | null;
  policies: Policy[];
  source_zone: string;
  posture_state: Device['posture_state'];
  certificate_serial: string;
  mfa: boolean;
  now?: Date;
}

export interface PolicyDecision {
  decision: 'allow' | 'deny';
  reason: string;
  policy_id: string | null;
  session_ttl_seconds: number | null;
}

function intersects(left: readonly string[], right: readonly string[]): boolean {
  const values = new Set(left);
  return right.some((item) => values.has(item));
}

function timeMatches(policy: Policy, now: Date): boolean {
  const conditions = policyConditionsObject(policy.conditions);
  if (conditions === null) return false;
  const { not_before: notBefore, not_after: notAfter, days_of_week_utc: days } = conditions;
  if ((notBefore !== undefined && typeof notBefore !== 'string') || (notAfter !== undefined && typeof notAfter !== 'string')) return false;
  if (notBefore) {
    const boundary = Date.parse(notBefore);
    if (!Number.isFinite(boundary) || now.getTime() < boundary) return false;
  }
  if (notAfter) {
    const boundary = Date.parse(notAfter);
    if (!Number.isFinite(boundary) || now.getTime() >= boundary) return false;
  }
  if (!daysOfWeekUtcAreWellFormed(days)) return false;
  if (days && !days.includes(now.getUTCDay())) return false;
  return true;
}

function parseFiniteTimestampMs(value: string): number | null {
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) ? timestamp : null;
}

function policyConditionsObject(conditions: Policy['conditions'] | undefined): Policy['conditions'] | null {
  if (!conditions || Array.isArray(conditions) || typeof conditions !== 'object') return null;
  return conditions;
}

function daysOfWeekUtcAreWellFormed(days: unknown): days is number[] | undefined {
  if (days === undefined) return true;
  if (!Array.isArray(days) || days.length === 0) return false;
  const uniqueDays = new Set(days);
  return uniqueDays.size === days.length
    && days.every((day) => Number.isInteger(day) && day >= 0 && day <= 6);
}

function validatePolicyConditionsForWrite(conditions: Policy['conditions']): void {
  const conditionObject = policyConditionsObject(conditions);
  if (conditionObject === null) {
    throw new DomainError('INVALID_POLICY_CONDITIONS', 'Policy conditions must be an object', 422);
  }
  const { not_before: notBeforeText, not_after: notAfterText } = conditionObject;
  if ((notBeforeText !== undefined && typeof notBeforeText !== 'string') || (notAfterText !== undefined && typeof notAfterText !== 'string')) {
    throw new DomainError('INVALID_POLICY_CONDITIONS', 'Policy time conditions must be well-formed finite instants', 422);
  }
  const notBefore = notBeforeText ? parseFiniteTimestampMs(notBeforeText) : null;
  const notAfter = notAfterText ? parseFiniteTimestampMs(notAfterText) : null;
  if ((notBeforeText && notBefore === null) || (notAfterText && notAfter === null)) {
    throw new DomainError('INVALID_POLICY_CONDITIONS', 'Policy time conditions must be well-formed finite instants', 422);
  }
  if (notBefore !== null && notAfter !== null && notAfter <= notBefore) {
    throw new DomainError('INVALID_POLICY_CONDITIONS', 'Policy not_after must be after not_before', 422);
  }
  if (!daysOfWeekUtcAreWellFormed(conditionObject.days_of_week_utc)) {
    throw new DomainError('INVALID_POLICY_CONDITIONS', 'Policy days_of_week_utc must contain unique UTC day numbers from 0 through 6', 422);
  }
}

function principalMatches(policy: Policy, identity: Identity): boolean {
  const identitySelected = policy.allowed_identity_ids.includes(identity.id);
  const groupSelected = intersects(identity.groups, policy.allowed_user_groups);
  switch (policy.principal_mode) {
    case 'ANY_AUTHENTICATED_ON_DEVICE':
      return policy.allowed_identity_ids.length === 0 && policy.allowed_user_groups.length === 0;
    case 'SELECTED_IDENTITIES':
      return policy.allowed_identity_ids.length > 0 && policy.allowed_user_groups.length === 0 && identitySelected;
    case 'SELECTED_GROUPS':
      return policy.allowed_identity_ids.length === 0 && policy.allowed_user_groups.length > 0 && groupSelected;
    case 'SELECTED_IDENTITIES_OR_GROUPS':
      return policy.allowed_identity_ids.length > 0 && policy.allowed_user_groups.length > 0 && (identitySelected || groupSelected);
    default:
      return false;
  }
}

function deviceMatches(policy: Policy, device: Device): boolean {
  const hasDeviceSelector = policy.allowed_device_ids.length > 0 || policy.allowed_device_groups.length > 0;
  if (!hasDeviceSelector) return policy.effect === 'deny';
  return policy.allowed_device_ids.includes(device.id) || policy.allowed_device_groups.includes(device.device_group);
}

function matches(policy: Policy, input: Required<Pick<PolicyDecisionInput, 'identity' | 'device' | 'application' | 'source_zone' | 'posture_state' | 'mfa'>> & { now: Date }): boolean {
  const { identity, device } = input;
  if (!identity || !device) return false;
  if (!principalMatches(policy, identity)) return false;
  if (!deviceMatches(policy, device)) return false;
  // A malformed allow record must not become an unrestricted grant if it was
  // inserted outside the validated API and database constraints.
  if (policy.effect === 'allow' && (policy.allowed_source_zones.length === 0 || policy.required_posture === null)) return false;
  if (policy.allowed_source_zones.length > 0 && !policy.allowed_source_zones.includes(input.source_zone)) return false;
  if (policy.required_posture && policy.required_posture !== input.posture_state) return false;
  if (policy.require_mfa && !input.mfa) return false;
  return timeMatches(policy, input.now);
}

export function evaluatePolicy(input: PolicyDecisionInput): PolicyDecision {
  const now = input.now ?? new Date();
  const nowMs = now.getTime();
  if (!Number.isFinite(nowMs)) return { decision: 'deny', reason: 'evaluation_time_invalid', policy_id: null, session_ttl_seconds: null };
  if (!input.application) return { decision: 'deny', reason: 'application_not_found', policy_id: null, session_ttl_seconds: null };
  if (input.application.status !== 'published') return { decision: 'deny', reason: 'application_not_published', policy_id: null, session_ttl_seconds: null };
  if (!hasCompletePublishedApplicationManifest(input.application)) {
    return { decision: 'deny', reason: 'application_manifest_invalid', policy_id: null, session_ttl_seconds: null };
  }
  if (!input.identity || input.identity.status !== 'active') return { decision: 'deny', reason: 'identity_not_active', policy_id: null, session_ttl_seconds: null };
  if (!input.device || input.device.status !== 'active') return { decision: 'deny', reason: 'device_not_active', policy_id: null, session_ttl_seconds: null };
  if (input.device.certificate_status !== 'valid' || input.device.certificate_revoked_at !== null) {
    return { decision: 'deny', reason: 'certificate_revoked', policy_id: null, session_ttl_seconds: null };
  }
  const registeredCertificateSerial = normalizeCertificateSerialNumber(input.device.certificate_serial);
  const presentedCertificateSerial = normalizeCertificateSerialNumber(input.certificate_serial);
  if (
    registeredCertificateSerial === null
    || presentedCertificateSerial === null
    || registeredCertificateSerial !== presentedCertificateSerial
  ) {
    return { decision: 'deny', reason: 'certificate_mismatch', policy_id: null, session_ttl_seconds: null };
  }
  const certificateNotBeforeMs = parseFiniteTimestampMs(input.device.certificate_not_before);
  const certificateNotAfterMs = parseFiniteTimestampMs(input.device.certificate_not_after);
  if (certificateNotBeforeMs === null || certificateNotAfterMs === null) {
    return { decision: 'deny', reason: 'certificate_validity_malformed', policy_id: null, session_ttl_seconds: null };
  }
  if (nowMs < certificateNotBeforeMs) {
    return { decision: 'deny', reason: 'certificate_not_yet_valid', policy_id: null, session_ttl_seconds: null };
  }
  if (nowMs >= certificateNotAfterMs) {
    return { decision: 'deny', reason: 'certificate_expired', policy_id: null, session_ttl_seconds: null };
  }
  if (input.device.posture_state !== input.posture_state) return { decision: 'deny', reason: 'posture_mismatch', policy_id: null, session_ttl_seconds: null };

  const context = {
    identity: input.identity,
    device: input.device,
    application: input.application,
    source_zone: input.source_zone,
    posture_state: input.posture_state,
    mfa: input.mfa,
    now,
  };
  const candidates = input.policies
    .filter((policy) => policy.enabled && policy.application_id === input.application?.id)
    .sort((left, right) => right.priority - left.priority || (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));
  const deny = candidates.find((policy) => policy.effect === 'deny' && matches(policy, context));
  if (deny) return { decision: 'deny', reason: 'explicit_deny', policy_id: deny.id, session_ttl_seconds: null };
  const allow = candidates.find((policy) => policy.effect === 'allow' && matches(policy, context));
  if (!allow) return { decision: 'deny', reason: 'no_matching_allow_policy', policy_id: null, session_ttl_seconds: null };
  return { decision: 'allow', reason: 'policy_matched', policy_id: allow.id, session_ttl_seconds: allow.session_ttl_seconds };
}

export function validatePolicyForWrite(policy: Pick<Policy,
  | 'effect'
  | 'principal_mode'
  | 'allowed_identity_ids'
  | 'allowed_user_groups'
  | 'allowed_device_ids'
  | 'allowed_device_groups'
  | 'allowed_source_zones'
  | 'required_posture'
  | 'conditions'
>): void {
  validatePolicyConditionsForWrite(policy.conditions);
  const identityCount = policy.allowed_identity_ids.length;
  const groupCount = policy.allowed_user_groups.length;
  const validPrincipalSelectors = (
    (policy.principal_mode === 'ANY_AUTHENTICATED_ON_DEVICE' && identityCount === 0 && groupCount === 0)
    || (policy.principal_mode === 'SELECTED_IDENTITIES' && identityCount > 0 && groupCount === 0)
    || (policy.principal_mode === 'SELECTED_GROUPS' && identityCount === 0 && groupCount > 0)
    || (policy.principal_mode === 'SELECTED_IDENTITIES_OR_GROUPS' && identityCount > 0 && groupCount > 0)
  );
  if (!validPrincipalSelectors) {
    throw new DomainError(
      'INVALID_POLICY_SELECTORS',
      'Principal selectors must exactly match principal_mode; only ANY_AUTHENTICATED_ON_DEVICE permits empty user selectors',
      422,
    );
  }
  if (policy.effect === 'allow') {
    if (policy.allowed_device_ids.length === 0 && policy.allowed_device_groups.length === 0) {
      throw new DomainError('UNSAFE_ALLOW_POLICY', 'Allow policies must select at least one exact device or device group', 422);
    }
    if (policy.allowed_source_zones.length === 0) {
      throw new DomainError('UNSAFE_ALLOW_POLICY', 'Allow policies must select at least one source zone', 422);
    }
    if (policy.required_posture === null) {
      throw new DomainError('UNSAFE_ALLOW_POLICY', 'Allow policies must require an explicit posture state', 422);
    }
  }
}
