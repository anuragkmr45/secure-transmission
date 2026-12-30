import { AuditService } from '../audit/service.js';
import { loadConfig } from '../config.js';
import {
  applyDemoDeviceAccessChange,
  evaluateDemoDeviceAccess,
  nextDemoUserScope,
  sameStringSet,
  validateDemoDeviceAllowlistPolicy,
  type DemoDeviceAccessAction,
  type DemoUserScope,
} from '../domain/demo-device-access.js';
import { createPool } from '../db.js';
import { PostgresStore } from '../store/postgres.js';

function option(name: string, fallback?: string): string {
  const index = process.argv.indexOf(`--${name}`);
  const value = index >= 0 ? process.argv[index + 1] : fallback;
  if (!value) throw new Error(`--${name} is required`);
  return value;
}

function optionalOption(name: string): string | null {
  const index = process.argv.indexOf(`--${name}`);
  const value = index >= 0 ? process.argv[index + 1] : undefined;
  return value ?? null;
}

if (process.env.DEMO_BOOTSTRAP_ENABLED !== 'true') {
  throw new Error('Demo device-access command is disabled. Use only the dedicated demo Compose overlay.');
}

const action = option('action') as 'grant' | 'revoke' | 'list' | 'check' | 'set-user-scope';
if (!['grant', 'revoke', 'list', 'check', 'set-user-scope'].includes(action)) {
  throw new Error('--action must be grant, revoke, list, check, or set-user-scope');
}
const fqdn = option('fqdn', 'restricted-app.campus.internal').toLowerCase();
const policyName = option('policy-name', 'Demo tunnel registered-device allowlist');
const identityUsername = option('identity-username', 'demo.admin');
const deviceId = optionalOption('device-id');
const identityId = optionalOption('identity-id');
const userScope = optionalOption('user-scope') as DemoUserScope | null;
if (!['list', 'set-user-scope'].includes(action) && !deviceId) throw new Error('--device-id is required for grant, revoke, and check');
if (action === 'set-user-scope' && !userScope) throw new Error('--user-scope is required for set-user-scope');
if (action === 'set-user-scope' && !['any_authenticated_on_device', 'selected_identity'].includes(userScope ?? '')) {
  throw new Error('--user-scope must be any_authenticated_on_device or selected_identity');
}
if (action === 'set-user-scope' && userScope === 'selected_identity' && !identityId) {
  throw new Error('--identity-id is required when --user-scope selected_identity');
}

const config = loadConfig();
const store = new PostgresStore(createPool(config.database));
const audit = new AuditService(store, config.fieldEncryptionKey);

try {
  const application = await store.findApplicationByFqdn(fqdn);
  if (!application) throw new Error(`Application ${fqdn} was not found`);
  const policies = await store.listPoliciesForApplication(application.id);
  const policy = policies.find((candidate) => candidate.name === policyName);
  if (!policy) throw new Error(`Policy ${policyName} was not found for ${fqdn}`);
  validateDemoDeviceAllowlistPolicy(policy);

  if (action === 'list') {
    const devices = await store.listDevices({ page: 1, page_size: 500 });
    const allowed = new Set(policy.allowed_device_ids);
    process.stdout.write(`${JSON.stringify({
      application: { id: application.id, fqdn: application.fqdn },
      policy: { id: policy.id, name: policy.name, version: policy.version, principal_mode: policy.principal_mode, allowed_identity_ids: policy.allowed_identity_ids },
      user_scope: {
        principal_mode: policy.principal_mode,
        allowed_identity_ids: policy.allowed_identity_ids,
        allowed_user_groups: policy.allowed_user_groups,
      },
      gateway_policy_epoch: await store.getGatewayPolicyEpoch(),
      allowed_device_ids: [...allowed].sort(),
      devices: devices.items.map((device) => ({
        id: device.id,
        external_id: device.external_id,
        hostname: device.hostname,
        status: device.status,
        posture_state: device.posture_state,
        certificate_serial: device.certificate_serial,
        certificate_status: device.certificate_status,
        allowed: allowed.has(device.id),
      })),
    })}\n`);
  } else if (action === 'check') {
    const [identity, device] = await Promise.all([
      store.findIdentityByUsername(identityUsername),
      store.getDevice(deviceId!),
    ]);
    const decision = evaluateDemoDeviceAccess({
      identity,
      device,
      application,
      policies,
    });
    process.stdout.write(`${JSON.stringify({
      application: { id: application.id, fqdn: application.fqdn, status: application.status },
      identity: identity
        ? { id: identity.id, username: identity.username, status: identity.status }
        : null,
      device: device
        ? {
            id: device.id,
            external_id: device.external_id,
            hostname: device.hostname,
            status: device.status,
            posture_state: device.posture_state,
            certificate_status: device.certificate_status,
            certificate_serial: device.certificate_serial,
            allowlisted: policy.allowed_device_ids.includes(device.id),
          }
        : null,
      decision,
      gateway_policy_epoch: await store.getGatewayPolicyEpoch(),
    })}\n`);
  } else if (action === 'set-user-scope') {
    const selectedIdentity = userScope === 'selected_identity'
      ? await store.getIdentity(identityId!)
      : null;
    if (userScope === 'selected_identity' && !selectedIdentity) {
      throw new Error(`Identity ${identityId} was not found`);
    }
    if (selectedIdentity?.status !== 'active') {
      throw new Error(`Identity ${identityId} is not active`);
    }
    const nextPrincipal = nextDemoUserScope(policy, userScope!, selectedIdentity?.id ?? null);
    const changed = policy.principal_mode !== nextPrincipal.principal_mode
      || !sameStringSet(policy.allowed_identity_ids, nextPrincipal.allowed_identity_ids)
      || !sameStringSet(policy.allowed_user_groups, nextPrincipal.allowed_user_groups);
    const updated = changed
      ? await audit.mutate({
          actor_type: 'system',
          actor_id: 'demo-admin',
          action: 'demo.policy.device_access.set-user-scope',
          resource_type: 'policy',
          resource_id: policy.id,
          result: 'success',
          details: {
            application_id: application.id,
            fqdn: application.fqdn,
            previous_principal_mode: policy.principal_mode,
            next_principal_mode: nextPrincipal.principal_mode,
            identity_id: selectedIdentity?.id ?? null,
          },
        }, async (transaction) => {
          const result = await transaction.replacePolicy(policy.id, {
            application_id: policy.application_id,
            name: policy.name,
            description: policy.description,
            effect: policy.effect,
            priority: policy.priority,
            enabled: policy.enabled,
            principal_mode: nextPrincipal.principal_mode,
            allowed_identity_ids: nextPrincipal.allowed_identity_ids,
            allowed_user_groups: nextPrincipal.allowed_user_groups,
            allowed_device_ids: policy.allowed_device_ids,
            allowed_device_groups: policy.allowed_device_groups,
            allowed_source_zones: policy.allowed_source_zones,
            required_posture: policy.required_posture,
            require_mfa: policy.require_mfa,
            session_ttl_seconds: policy.session_ttl_seconds,
            conditions: policy.conditions,
            expected_version: policy.version,
          });
          if (!result) throw new Error('Policy changed while demo user-scope update was running');
          return result;
        })
      : policy;
    process.stdout.write(`${JSON.stringify({
      action,
      changed,
      application: { id: application.id, fqdn: application.fqdn },
      policy: {
        id: updated.id,
        name: updated.name,
        version: updated.version,
        principal_mode: updated.principal_mode,
        allowed_identity_ids: updated.allowed_identity_ids,
        allowed_user_groups: updated.allowed_user_groups,
      },
      selected_identity: selectedIdentity
        ? { id: selectedIdentity.id, username: selectedIdentity.username, status: selectedIdentity.status }
        : null,
      gateway_policy_epoch: await store.getGatewayPolicyEpoch(),
    })}\n`);
  } else {
    const device = await store.getDevice(deviceId!);
    if (!device) throw new Error(`Device ${deviceId} was not found`);
    const change = applyDemoDeviceAccessChange(policy, device.id, action as DemoDeviceAccessAction);
    const updated = change.changed
      ? await audit.mutate({
          actor_type: 'system',
          actor_id: 'demo-admin',
          action: `demo.policy.device_access.${action}`,
          resource_type: 'policy',
          resource_id: policy.id,
          result: 'success',
          details: {
            application_id: application.id,
            fqdn: application.fqdn,
            device_id: device.id,
            exact_device_count_before: change.before.length,
            exact_device_count_after: change.after.length,
          },
        }, async (transaction) => {
          const result = await transaction.replacePolicy(policy.id, {
            application_id: policy.application_id,
            name: policy.name,
            description: policy.description,
            effect: policy.effect,
            priority: policy.priority,
            enabled: policy.enabled,
            principal_mode: policy.principal_mode,
            allowed_identity_ids: policy.allowed_identity_ids,
            allowed_user_groups: policy.allowed_user_groups,
            allowed_device_ids: change.after,
            allowed_device_groups: policy.allowed_device_groups,
            allowed_source_zones: policy.allowed_source_zones,
            required_posture: policy.required_posture,
            require_mfa: policy.require_mfa,
            session_ttl_seconds: policy.session_ttl_seconds,
            conditions: policy.conditions,
            expected_version: policy.version,
          });
          if (!result) throw new Error('Policy changed while demo access update was running');
          return result;
        })
      : policy;
    process.stdout.write(`${JSON.stringify({
      action,
      changed: change.changed,
      application: { id: application.id, fqdn: application.fqdn },
      policy: {
        id: updated.id,
        name: updated.name,
        version: updated.version,
        allowed_device_ids: updated.allowed_device_ids,
      },
      gateway_policy_epoch: await store.getGatewayPolicyEpoch(),
      device: {
        id: device.id,
        external_id: device.external_id,
        hostname: device.hostname,
        status: device.status,
        posture_state: device.posture_state,
        certificate_status: device.certificate_status,
      },
    })}\n`);
  }
} finally {
  await store.close();
}
