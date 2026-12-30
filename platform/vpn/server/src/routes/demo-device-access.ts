import { Type, type Static } from '@sinclair/typebox';
import type { FastifyInstance } from 'fastify';
import type { AuditService } from '../audit/service.js';
import {
  applyDemoDeviceAccessChange,
  evaluateDemoDeviceAccess,
  nextDemoUserScope,
  sameStringSet,
  validateDemoDeviceAllowlistPolicy,
  type DemoDeviceAccessAction,
  type DemoUserScope,
} from '../domain/demo-device-access.js';
import { DomainError } from '../errors.js';
import type { AuthGuard } from '../http/auth-guard.js';
import type { ControlPlaneStore } from '../store/types.js';
import type { Application, Device, Identity, JsonObject, Policy, Principal } from '../types.js';

const UuidSchema = Type.String({ pattern: '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$' });
const FqdnSchema = Type.String({
  minLength: 4,
  maxLength: 253,
  pattern: '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$',
});

const DemoDeviceAccessBodySchema = Type.Object({
  action: Type.Union([
    Type.Literal('list'),
    Type.Literal('grant'),
    Type.Literal('revoke'),
    Type.Literal('check'),
    Type.Literal('set-user-scope'),
  ]),
  device_id: Type.Optional(UuidSchema),
  identity_id: Type.Optional(UuidSchema),
  user_scope: Type.Optional(Type.Union([
    Type.Literal('any_authenticated_on_device'),
    Type.Literal('selected_identity'),
  ])),
  application_fqdn: Type.Optional(FqdnSchema),
  policy_name: Type.Optional(Type.String({ minLength: 1, maxLength: 150 })),
  identity_username: Type.Optional(Type.String({ minLength: 1, maxLength: 128, pattern: '^[A-Za-z0-9._@-]+$' })),
}, { additionalProperties: false });

type DemoDeviceAccessBody = Static<typeof DemoDeviceAccessBodySchema>;

interface Dependencies {
  store: ControlPlaneStore;
  audit: AuditService;
  guard: AuthGuard;
  demoBootstrapEnabled: boolean;
}

const DEFAULT_APPLICATION_FQDN = 'restricted-app.campus.internal';
const DEFAULT_POLICY_NAME = 'Demo tunnel registered-device allowlist';
const DEFAULT_IDENTITY_USERNAME = 'demo.admin';

export async function registerDemoDeviceAccessRoutes(app: FastifyInstance, deps: Dependencies): Promise<void> {
  app.post<{ Body: DemoDeviceAccessBody }>('/demo/device-access', {
    preHandler: deps.guard.require('policies:write'),
    schema: { body: DemoDeviceAccessBodySchema },
  }, async (request) => {
    const principal = requireDemoAdministrator(request.principal, deps.demoBootstrapEnabled);
    const action = request.body.action;
    const applicationFqdn = (request.body.application_fqdn ?? DEFAULT_APPLICATION_FQDN).toLowerCase();
    const policyName = request.body.policy_name ?? DEFAULT_POLICY_NAME;
    const identityUsername = request.body.identity_username ?? DEFAULT_IDENTITY_USERNAME;
    if (!['list', 'set-user-scope'].includes(action) && !request.body.device_id) {
      throw new DomainError('DEVICE_ID_REQUIRED', 'device_id is required for grant, revoke, and check actions.', 400);
    }
    if (action === 'set-user-scope' && !request.body.user_scope) {
      throw new DomainError('USER_SCOPE_REQUIRED', 'user_scope is required for set-user-scope.', 400);
    }
    if (action === 'set-user-scope' && request.body.user_scope === 'selected_identity' && !request.body.identity_id) {
      throw new DomainError('IDENTITY_ID_REQUIRED', 'identity_id is required when user_scope is selected_identity.', 400);
    }

    const auditDetails: JsonObject = {
      action,
      application_fqdn: applicationFqdn,
      policy_name: policyName,
      device_id: request.body.device_id ?? null,
      identity_id: request.body.identity_id ?? null,
      user_scope: request.body.user_scope ?? null,
      identity_username: identityUsername,
    };

    if (action === 'grant' || action === 'revoke' || action === 'set-user-scope') {
      return deps.audit.mutateForPrincipal(principal, {
        action: `demo.policy.device_access.${action}`,
        resource_type: 'policy',
        result: 'success',
        source_ip: request.ip,
        request_id: request.id,
        details: auditDetails,
      }, async (transaction) => {
        const { application, policy } = await loadDemoPolicy(transaction, applicationFqdn, policyName);
        if (action === 'set-user-scope') {
          const selectedIdentity = request.body.user_scope === 'selected_identity'
            ? await requireIdentity(transaction, request.body.identity_id!)
            : null;
          const nextPrincipal = nextDemoUserScope(policy, request.body.user_scope! as DemoUserScope, selectedIdentity?.id ?? null);
          const changed = policy.principal_mode !== nextPrincipal.principal_mode
            || !sameStringSet(policy.allowed_identity_ids, nextPrincipal.allowed_identity_ids)
            || policy.allowed_user_groups.length > 0;
          Object.assign(auditDetails, {
            application_id: application.id,
            policy_id: policy.id,
            previous_principal_mode: policy.principal_mode,
            next_principal_mode: nextPrincipal.principal_mode,
            changed,
          });
          const updated = changed
            ? await transaction.replacePolicy(policy.id, {
              application_id: policy.application_id,
              name: policy.name,
              description: policy.description,
              effect: policy.effect,
              priority: policy.priority,
              enabled: policy.enabled,
              principal_mode: nextPrincipal.principal_mode,
              allowed_identity_ids: nextPrincipal.allowed_identity_ids,
              allowed_user_groups: [],
              allowed_device_ids: policy.allowed_device_ids,
              allowed_device_groups: policy.allowed_device_groups,
              allowed_source_zones: policy.allowed_source_zones,
              required_posture: policy.required_posture,
              require_mfa: policy.require_mfa,
              session_ttl_seconds: policy.session_ttl_seconds,
              conditions: policy.conditions,
              expected_version: policy.version,
            })
            : policy;
          if (!updated) {
            throw new DomainError('POLICY_VERSION_CONFLICT', 'Policy changed while the demo user-scope update was running.', 409);
          }
          return userScopeResponse(
            application,
            updated,
            selectedIdentity,
            changed,
            await transaction.getGatewayPolicyEpoch(),
          );
        }
        const device = await requireDevice(transaction, request.body.device_id!);
        const change = applyDemoDeviceAccessChange(policy, device.id, action as DemoDeviceAccessAction);
        Object.assign(auditDetails, {
          application_id: application.id,
          policy_id: policy.id,
          device_external_id: device.external_id,
          exact_device_count_before: change.before.length,
          exact_device_count_after: change.after.length,
          changed: change.changed,
        });
        const updated = change.changed
          ? await transaction.replacePolicy(policy.id, {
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
          })
          : policy;
        if (!updated) {
          throw new DomainError('POLICY_VERSION_CONFLICT', 'Policy changed while the demo access update was running.', 409);
        }
        return grantRevokeResponse(
          action,
          application,
          updated,
          device,
          change.changed,
          await transaction.getGatewayPolicyEpoch(),
        );
      });
    }

    return deps.audit.snapshotForPrincipal(principal, {
      action: `demo.policy.device_access.${action}`,
      resource_type: 'policy',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: auditDetails,
    }, async (transaction) => {
      const { application, policies, policy } = await loadDemoPolicy(transaction, applicationFqdn, policyName);
      Object.assign(auditDetails, {
        application_id: application.id,
        policy_id: policy.id,
        policy_version: policy.version,
      });
      if (action === 'list') {
        const devices = await transaction.listDevices({ page: 1, page_size: 500 });
        const allowed = new Set(policy.allowed_device_ids);
        return {
          action,
          application: applicationSummary(application),
          policy: policySummary(policy),
          user_scope: userScopeSummary(policy),
          gateway_policy_epoch: await transaction.getGatewayPolicyEpoch(),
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
        };
      }

      const [identity, device] = await Promise.all([
        transaction.findIdentityByUsername(identityUsername),
        transaction.getDevice(request.body.device_id!),
      ]);
      const decision = evaluateDemoDeviceAccess({
        identity,
        device,
        application,
        policies,
      });
      Object.assign(auditDetails, {
        identity_id: identity?.id ?? null,
        device_exists: device !== null,
        decision: decision.decision,
        reason: decision.reason,
      });
      return {
        action,
        application: applicationSummary(application),
        policy: policySummary(policy),
        gateway_policy_epoch: await transaction.getGatewayPolicyEpoch(),
        identity: identity ? identitySummary(identity) : null,
        device: device ? deviceSummary(device, policy) : null,
        decision,
      };
    });
  });
}

function requireDemoAdministrator(principal: Principal | null, demoBootstrapEnabled: boolean): Principal {
  if (!demoBootstrapEnabled) {
    throw new DomainError('DEMO_BOOTSTRAP_DISABLED', 'Demo device-access control is disabled outside the dedicated demo environment.', 403);
  }
  if (!principal || principal.auth_type !== 'session') {
    throw new DomainError('DEMO_SESSION_REQUIRED', 'Demo device-access control requires an administrator browser session.', 403);
  }
  if (!principal.mfa_authenticated_at) {
    throw new DomainError('MFA_REQUIRED', 'Demo device-access control requires an MFA-authenticated administrator session.', 403);
  }
  return principal;
}

async function loadDemoPolicy(
  store: ControlPlaneStore,
  applicationFqdn: string,
  policyName: string,
): Promise<{ application: Application; policies: Policy[]; policy: Policy }> {
  const application = await store.findApplicationByFqdn(applicationFqdn);
  if (!application) throw new DomainError('APPLICATION_NOT_FOUND', `Application ${applicationFqdn} was not found.`, 404);
  const policies = await store.listPoliciesForApplication(application.id);
  const policy = policies.find((candidate) => candidate.name === policyName);
  if (!policy) throw new DomainError('DEMO_POLICY_NOT_FOUND', `Policy ${policyName} was not found for ${applicationFqdn}.`, 404);
  validateDemoDeviceAllowlistPolicy(policy);
  return { application, policies, policy };
}

async function requireDevice(store: ControlPlaneStore, deviceId: string): Promise<Device> {
  const device = await store.getDevice(deviceId);
  if (!device) throw new DomainError('DEVICE_NOT_FOUND', `Device ${deviceId} was not found.`, 404);
  return device;
}

async function requireIdentity(store: ControlPlaneStore, identityId: string): Promise<Identity> {
  const identity = await store.getIdentity(identityId);
  if (!identity) throw new DomainError('IDENTITY_NOT_FOUND', `Identity ${identityId} was not found.`, 404);
  if (identity.status !== 'active') {
    throw new DomainError('IDENTITY_NOT_ACTIVE', `Identity ${identityId} is not active.`, 422);
  }
  return identity;
}

function applicationSummary(application: Application) {
  return { id: application.id, fqdn: application.fqdn, name: application.name, status: application.status };
}

function policySummary(policy: Policy) {
  return {
    id: policy.id,
    name: policy.name,
    version: policy.version,
    allowed_device_ids: policy.allowed_device_ids,
  };
}

function identitySummary(identity: Identity) {
  return { id: identity.id, username: identity.username, status: identity.status };
}

function deviceSummary(device: Device, policy: Policy) {
  return {
    id: device.id,
    external_id: device.external_id,
    hostname: device.hostname,
    status: device.status,
    posture_state: device.posture_state,
    certificate_status: device.certificate_status,
    certificate_serial: device.certificate_serial,
    allowed: policy.allowed_device_ids.includes(device.id),
  };
}

function userScopeSummary(policy: Policy) {
  return {
    principal_mode: policy.principal_mode,
    allowed_identity_ids: policy.allowed_identity_ids,
    allowed_user_groups: policy.allowed_user_groups,
  };
}

function userScopeResponse(
  application: Application,
  policy: Policy,
  selectedIdentity: Identity | null,
  changed: boolean,
  gatewayPolicyEpoch: number,
) {
  return {
    action: 'set-user-scope',
    changed,
    application: applicationSummary(application),
    policy: policySummary(policy),
    user_scope: userScopeSummary(policy),
    selected_identity: selectedIdentity ? identitySummary(selectedIdentity) : null,
    gateway_policy_epoch: gatewayPolicyEpoch,
  };
}

function grantRevokeResponse(
  action: DemoDeviceAccessAction,
  application: Application,
  policy: Policy,
  device: Device,
  changed: boolean,
  gatewayPolicyEpoch: number,
) {
  return {
    action,
    changed,
    application: applicationSummary(application),
    policy: policySummary(policy),
    gateway_policy_epoch: gatewayPolicyEpoch,
    device: deviceSummary(device, policy),
  };
}
