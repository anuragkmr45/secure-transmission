import type { GatewayPolicyMaterial } from '../store/types.js';

export const GATEWAY_POLICY_CACHE_SAFETY_MS = 60_000;

export function sessionMatchesDeployment(
  session: GatewayPolicyMaterial['sessions'][number],
  application: GatewayPolicyMaterial['applications'][number],
): boolean {
  return session.application_id === application.id
    && (session.deployment_change_id ?? null) === (application.deployment_change_id ?? null);
}

function daysOfWeekUtcAreWellFormed(days: unknown): days is number[] | undefined {
  if (days === undefined) return true;
  if (!Array.isArray(days) || days.length === 0) return false;
  const uniqueDays = new Set(days);
  return uniqueDays.size === days.length
    && days.every((day) => Number.isInteger(day) && day >= 0 && day <= 6);
}

function policyConditionsObject(
  conditions: GatewayPolicyMaterial['policies'][number]['conditions'] | undefined,
): GatewayPolicyMaterial['policies'][number]['conditions'] | null {
  if (!conditions || Array.isArray(conditions) || typeof conditions !== 'object') return null;
  return conditions;
}

function optionalConditionTimestampIsString(value: unknown): value is string | undefined {
  return value === undefined || typeof value === 'string';
}

export function gatewayPolicyRevalidationDeadline(
  material: GatewayPolicyMaterial,
  gatewayServiceTokenExpiresAt: string,
  evaluatedAt: Date,
): number {
  const nowMs = evaluatedAt.getTime();
  let deadline = nowMs + GATEWAY_POLICY_CACHE_SAFETY_MS;
  const expiry = (value: string): void => {
    const parsed = Date.parse(value);
    deadline = !Number.isFinite(parsed) || parsed <= nowMs
      ? nowMs
      : Math.min(deadline, parsed);
  };
  const futureTransition = (value: string | undefined): void => {
    if (value === undefined) return;
    const parsed = Date.parse(value);
    if (!Number.isFinite(parsed)) {
      deadline = nowMs;
    } else if (parsed > nowMs) {
      deadline = Math.min(deadline, parsed);
    }
  };

  expiry(gatewayServiceTokenExpiresAt);
  for (const session of material.sessions) {
    expiry(session.authorization_expires_at);
    expiry(session.lease_expires_at);
  }
  for (const state of material.gateway_runtime_states) {
    const lastHeartbeatAtMs = state.last_heartbeat_at === null
      ? Number.NaN
      : Date.parse(state.last_heartbeat_at);
    const leaseExpiresAtMs = state.lease_expires_at === null
      ? Number.NaN
      : Date.parse(state.lease_expires_at);
    if (
      state.lease_expires_at === null
      || state.last_heartbeat_at === null
      || state.desired_state === 'disabled'
      || state.reported_state !== 'ready'
      || !Number.isSafeInteger(state.active_sessions)
      || !Number.isSafeInteger(state.maximum_sessions)
      || state.active_sessions < 0
      || state.maximum_sessions < 1
      || state.active_sessions > state.maximum_sessions
      || state.firewall_generation !== state.policy_generation
      || state.policy_epoch < 1
      || state.policy_generation < 1
      || state.firewall_generation < 1
      || !Number.isFinite(lastHeartbeatAtMs)
      || !Number.isFinite(leaseExpiresAtMs)
      || lastHeartbeatAtMs > nowMs
      || leaseExpiresAtMs <= lastHeartbeatAtMs
    ) {
      deadline = nowMs;
      continue;
    }
    expiry(state.lease_expires_at);
  }
  for (const device of material.devices) {
    futureTransition(device.certificate_not_before);
    expiry(device.certificate_not_after);
  }
  for (const credential of material.credentials) {
    futureTransition(credential.not_before);
    expiry(credential.not_after);
  }
  for (const token of material.gateway_tokens) expiry(token.expires_at);
  for (const policy of material.policies) {
    if (!policy.enabled) continue;
    const conditions = policyConditionsObject(policy.conditions);
    if (
      conditions === null
      || !optionalConditionTimestampIsString(conditions.not_before)
      || !optionalConditionTimestampIsString(conditions.not_after)
      || !daysOfWeekUtcAreWellFormed(conditions.days_of_week_utc)
    ) {
      deadline = nowMs;
      continue;
    }
    futureTransition(conditions.not_before);
    futureTransition(conditions.not_after);
    if (conditions.days_of_week_utc !== undefined) {
      deadline = Math.min(deadline, Date.UTC(
        evaluatedAt.getUTCFullYear(),
        evaluatedAt.getUTCMonth(),
        evaluatedAt.getUTCDate() + 1,
      ));
    }
  }
  return deadline;
}
