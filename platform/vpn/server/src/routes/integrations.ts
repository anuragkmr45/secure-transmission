import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { AuditService } from '../audit/service.js';
import { DomainError } from '../errors.js';
import type { AppConfig } from '../config.js';
import { DEFAULT_DEVICE_POSTURE_MAX_AGE_SECONDS } from '../domain/device-posture-freshness.js';
import {
  externalApplicationRuntimeReadiness,
  type ExternalApplicationRuntimeReadiness,
  type ExternalApplicationRuntimeSnapshots,
} from '../domain/external-application-runtime.js';
import { evaluatePolicy } from '../domain/policy.js';
import { pqcEvidencePublicSummary } from '../domain/pqc-capability-evidence.js';
import type { AuthGuard } from '../http/auth-guard.js';
import { peerThumbprint } from '../http/mtls-peer.js';
import {
  ClientApplicationsQuerySchema,
  IdParamsSchema,
  IntegrationEventBodySchema,
  IntegrationSnapshotBodySchema,
  IntegrationSourceParamsSchema,
  IntegrationWebhookSubscriptionBodySchema,
  IntegrationWebhookSubscriptionUpdateBodySchema,
  PageQuerySchema,
  pageRequest,
  type ClientApplicationsQuery,
  type IdParams,
  type IntegrationEventBody,
  type IntegrationSnapshotBody,
  type IntegrationSourceParams,
  type IntegrationWebhookSubscriptionBody,
  type IntegrationWebhookSubscriptionUpdateBody,
  type PageQuery,
} from '../schemas.js';
import type { ControlPlaneStore } from '../store/types.js';
import type {
  Application,
  ApplicationAccessBinding,
  Device,
  GatewayRuntimeState,
  Identity,
  JsonObject,
  Policy,
  Principal,
} from '../types.js';
import { requireDemoMtlsDevice } from './demo-onboarding.js';
import { requireRecentAcceptedDevicePosture } from './device-posture-authorization.js';

interface Dependencies {
  config: AppConfig;
  store: ControlPlaneStore;
  audit: AuditService;
  guard: AuthGuard;
}

const POLLING_OWNED_INTEGRATION_SOURCES = new Set(['hexdns', 'hexshield']);
const CANONICAL_UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;

export async function registerIntegrationRoutes(app: FastifyInstance, deps: Dependencies): Promise<void> {
  app.get('/integrations/capabilities', {
    preHandler: deps.guard.require('integrations:read'),
  }, async () => ({
    schemaVersion: 1,
    authority: 'secureTransmission',
    supportedSources: ['hexdns', 'hexshield'],
    inbound: {
      mode: 'disabled_for_polling_owned_sources',
      pollingOwnedSources: [...POLLING_OWNED_INTEGRATION_SOURCES],
      events: {
        path: '/api/v1/integrations/events',
        enabled: false,
      },
      snapshots: {
        path: '/api/v1/integrations/snapshots/{source}',
        enabled: false,
      },
      sourceStatus: '/api/v1/integrations/sources/{source}/status',
    },
    outbound: {
      webhookSubscriptions: '/api/v1/integrations/webhook-subscriptions',
      pollingUntilStableSignedWebhooks: true,
    },
    forbiddenMaterial: [
      'raw seed',
      'entropy sample',
      'private key',
      'certificate private material',
      'API token',
      'password',
      'OTP',
    ],
    eventTypes: [
      'application.activated',
      'application.suspended',
      'application.retired',
      'dns.published',
      'dns.drift_detected',
      'certificate.renewed',
      'certificate.revoked',
    ],
    provisionalEventTypes: ['key.lifecycle'],
    keyLifecycle: {
      contractVersion: 1,
      metadataSchema: '/contracts/integrations/key-lifecycle-metadata.v1.schema.json',
      intake: 'disabled_pending_signed_source_contract',
      privateMaterialAccepted: false,
    },
  }));

  app.post<{ Body: IntegrationEventBody }>('/integrations/events', {
    preHandler: deps.guard.require('integrations:write'),
    schema: { body: IntegrationEventBodySchema },
  }, async (request) => {
    rejectPollingOwnedInboundSource(request.body.source, request.body.type);
  });

  app.put<{ Params: IntegrationSourceParams; Body: IntegrationSnapshotBody }>('/integrations/snapshots/:source', {
    preHandler: deps.guard.require('integrations:write'),
    schema: { params: IntegrationSourceParamsSchema, body: IntegrationSnapshotBodySchema },
  }, async (request) => {
    rejectPollingOwnedInboundSource(request.params.source);
  });

  app.get<{ Params: IntegrationSourceParams }>('/integrations/sources/:source/status', {
    preHandler: deps.guard.require('integrations:read'),
    schema: { params: IntegrationSourceParamsSchema },
  }, async (request) => deps.store.getIntegrationSourceStatus(request.params.source));

  app.get<{ Querystring: PageQuery }>('/integrations/webhook-subscriptions', {
    preHandler: deps.guard.require('integrations:read'),
    schema: { querystring: PageQuerySchema },
  }, async (request) => deps.store.listIntegrationWebhookSubscriptions(pageRequest(request.query)));

  app.post<{ Body: IntegrationWebhookSubscriptionBody }>('/integrations/webhook-subscriptions', {
    preHandler: deps.guard.require('integrations:webhooks:manage'),
    schema: { body: IntegrationWebhookSubscriptionBodySchema },
  }, async (request, reply) => {
    const actor = requirePrincipal(request);
    const created = await deps.audit.mutateForPrincipal(actor, {
      action: 'integration.webhook_subscription.create',
      resource_type: 'integration_webhook_subscription',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        source: request.body.source,
        event_type_count: request.body.eventTypes.length,
        endpoint_origin: safeEndpointOrigin(request.body.url),
        signing_key_id: request.body.signingKeyId,
        mtls_identity_configured: request.body.mtlsIdentity.length > 0,
      },
    }, (transaction) => transaction.createIntegrationWebhookSubscription({
      source: request.body.source,
      url: request.body.url,
      eventTypes: request.body.eventTypes,
      signingKeyId: request.body.signingKeyId,
      mtlsIdentity: request.body.mtlsIdentity,
    }));
    return reply.code(201).send(created);
  });

  app.patch<{ Params: IdParams; Body: IntegrationWebhookSubscriptionUpdateBody }>('/integrations/webhook-subscriptions/:id', {
    preHandler: deps.guard.require('integrations:webhooks:manage'),
    schema: { params: IdParamsSchema, body: IntegrationWebhookSubscriptionUpdateBodySchema },
  }, async (request) => {
    const actor = requirePrincipal(request);
    const details: JsonObject = {
      requested_version: request.body.expectedVersion,
    };
    const updated = await deps.audit.mutateForPrincipal(actor, {
      action: 'integration.webhook_subscription.update',
      resource_type: 'integration_webhook_subscription',
      resource_id: request.params.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details,
    }, async (transaction) => {
      const current = await transaction.getIntegrationWebhookSubscription(
        request.params.id,
      );
      if (!current) {
        throw new DomainError(
          'NOT_FOUND',
          'Webhook subscription not found',
          404,
        );
      }
      const nextUrl = request.body.url ?? current.url;
      const nextEventTypes = request.body.eventTypes ?? current.eventTypes;
      const nextStatus = request.body.status ?? current.status;
      const nextSigningKeyId =
        request.body.signingKeyId ?? current.signingKeyId;
      const nextMtlsIdentity =
        request.body.mtlsIdentity ?? current.mtlsIdentity;
      Object.assign(details, {
        source: current.source,
        previous_status: current.status,
        status: nextStatus,
        event_type_count: nextEventTypes.length,
        endpoint_origin: safeEndpointOrigin(nextUrl),
        signing_key_id: nextSigningKeyId,
        mtls_identity_configured: nextMtlsIdentity.length > 0,
        previous_version: current.version,
      });
      const result = await transaction.replaceIntegrationWebhookSubscription(current.id, {
        source: current.source,
        url: nextUrl,
        eventTypes: nextEventTypes,
        status: nextStatus,
        signingKeyId: nextSigningKeyId,
        mtlsIdentity: nextMtlsIdentity,
        expectedVersion: request.body.expectedVersion,
      });
      if (!result) {
        throw new DomainError(
          'VERSION_CONFLICT',
          'Webhook subscription was modified by another request',
          409,
        );
      }
      return result;
    });
    return updated;
  });

  app.delete<{ Params: IdParams }>('/integrations/webhook-subscriptions/:id', {
    preHandler: deps.guard.require('integrations:webhooks:manage'),
    schema: { params: IdParamsSchema },
  }, async (request, reply) => {
    const actor = requirePrincipal(request);
    const details: JsonObject = {};
    await deps.audit.mutateForPrincipal(actor, {
      action: 'integration.webhook_subscription.delete',
      resource_type: 'integration_webhook_subscription',
      resource_id: request.params.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details,
    }, async (transaction) => {
      const current = await transaction.getIntegrationWebhookSubscription(
        request.params.id,
      );
      if (!current) {
        throw new DomainError(
          'NOT_FOUND',
          'Webhook subscription not found',
          404,
        );
      }
      Object.assign(details, {
        source: current.source,
        status: current.status,
        event_type_count: current.eventTypes.length,
        endpoint_origin: safeEndpointOrigin(current.url),
        signing_key_id: current.signingKeyId,
        previous_version: current.version,
      });
      const result = await transaction.deleteIntegrationWebhookSubscription(
        request.params.id,
        current.version,
      );
      if (!result) {
        throw new DomainError(
          'VERSION_CONFLICT',
          'Webhook subscription was modified by another request',
          409,
        );
      }
      return result;
    });
    return reply.code(204).send();
  });

  app.get<{ Querystring: ClientApplicationsQuery }>('/client/applications', {
    preHandler: deps.guard.authenticate,
    schema: { querystring: ClientApplicationsQuerySchema },
  }, async (request) => {
    const actor = requireSessionPrincipal(request);
    if (!actor.mfa_authenticated_at) throw new DomainError('MFA_REQUIRED', 'The client catalog requires a current MFA session', 403);
    if (request.query.device_id) {
      throw new DomainError('CALLER_DEVICE_CONTEXT_REJECTED', 'Device identity is derived only from the presented certificate', 400);
    }
    const device = await requireDemoMtlsDevice(request, deps.config, deps.store);
    requireDemoSessionDeviceBinding(actor, device, deps.config);
    await requireRecentAcceptedDevicePosture(
      deps.store,
      device.id,
      peerThumbprint(request, deps.config.tunnelBroker!),
      Date.now(),
      deps.config.tunnelBroker?.devicePostureMaxAgeSeconds
        ?? DEFAULT_DEVICE_POSTURE_MAX_AGE_SECONDS,
    );
    const identity = await deps.store.getIdentity(actor.subject);
    if (!identity) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
    const [applications, pqcEvidence, gatewayRuntimeStates, externalSnapshots] = await Promise.all([
      deps.store.listApplications({ page: 1, page_size: 100, status: 'published' }),
      deps.store.getLatestPqcCapabilityEvidence(),
      deps.store.listGatewayRuntimeStates(),
      loadExternalRuntimeSnapshots(deps.store, deps.config),
    ]);
    const authorizedApplications: Application[] = [];
    for (const application of applications.items) {
      const policies = await deps.store.listPoliciesForApplication(application.id);
      if (clientApplicationIsAuthorized(application, policies, identity, device, deps.config, actor)) {
        authorizedApplications.push(application);
      }
    }
    const generatedAtMs = Date.now();
    const gatewayRuntime = acceptingGatewayRuntime(deps.config, gatewayRuntimeStates, generatedAtMs);
    if (authorizedApplications.length > 0 && !gatewayRuntime) {
      throw new DomainError(
        'NO_HEALTHY_GATEWAY',
        'No commissioned gateway currently has a live accepting lease with synchronized policy and firewall state',
        503,
      );
    }
    const items = gatewayRuntime
      ? authorizedApplications.map((application) => secureClientBinding(
        application,
        gatewayRuntime,
        externalApplicationRuntimeReadiness(
          application,
          deps.config.externalApplicationRuntime,
          externalSnapshots,
          generatedAtMs,
        ),
      ))
      : [];
    return {
      schemaVersion: 1,
      generatedAt: new Date(generatedAtMs).toISOString(),
      deviceContext: 'certificate',
      pqcCapability: pqcEvidencePublicSummary(pqcEvidence),
      items,
    };
  });

  app.get<{ Params: IdParams }>('/application-access-bindings/:id', {
    preHandler: deps.guard.authenticate,
    schema: { params: IdParamsSchema },
  }, async (request) => {
    const actor = requireSessionPrincipal(request);
    if (!actor.mfa_authenticated_at) throw new DomainError('MFA_REQUIRED', 'Application access requires a current MFA session', 403);
    const device = await requireDemoMtlsDevice(request, deps.config, deps.store);
    requireDemoSessionDeviceBinding(actor, device, deps.config);
    await requireRecentAcceptedDevicePosture(
      deps.store,
      device.id,
      peerThumbprint(request, deps.config.tunnelBroker!),
      Date.now(),
      deps.config.tunnelBroker?.devicePostureMaxAgeSeconds
        ?? DEFAULT_DEVICE_POSTURE_MAX_AGE_SECONDS,
    );
    const application = await deps.store.getApplication(request.params.id);
    if (!application || application.status !== 'published') {
      throw new DomainError('NOT_FOUND', 'Application access binding not found', 404);
    }
    const identity = await deps.store.getIdentity(actor.subject);
    if (!identity) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
    const policies = await deps.store.listPoliciesForApplication(application.id);
    if (!clientApplicationIsAuthorized(application, policies, identity, device, deps.config, actor)) {
      throw new DomainError('FORBIDDEN', 'Application is not authorized for this session', 403);
    }
    const gatewayRuntime = acceptingGatewayRuntime(
      deps.config,
      await deps.store.listGatewayRuntimeStates(),
      Date.now(),
    );
    if (!gatewayRuntime) {
      throw new DomainError(
        'NO_HEALTHY_GATEWAY',
        'No commissioned gateway currently has a live accepting lease with synchronized policy and firewall state',
        503,
      );
    }
    const runtimeReadiness = externalApplicationRuntimeReadiness(
      application,
      deps.config.externalApplicationRuntime,
      await loadExternalRuntimeSnapshots(deps.store, deps.config),
      Date.now(),
    );
    if (!runtimeReadiness.ready) {
      throw new DomainError(
        'APPLICATION_EXTERNAL_RUNTIME_NOT_READY',
        'HexShield or HexDNS has not confirmed this application is live and safe for access',
        503,
        { application_id: application.id, reason: runtimeReadiness.code },
      );
    }
    return secureClientBinding(application, gatewayRuntime, runtimeReadiness);
  });
}

function rejectPollingOwnedInboundSource(source: string, eventType?: string): never {
  if (source === 'hexdns' && eventType === 'key.lifecycle') {
    throw new DomainError(
      'KEY_LIFECYCLE_INTAKE_NOT_COMMISSIONED',
      'HexDNS key-lifecycle intake is disabled until a signed source-bound contract is commissioned',
      503,
    );
  }
  if (POLLING_OWNED_INTEGRATION_SOURCES.has(source)) {
    throw new DomainError(
      'INTEGRATION_INBOUND_SOURCE_POLLING_OWNED',
      'HexDNS and HexShield state is accepted only by the pinned polling worker; generic inbound writes are disabled',
      409,
    );
  }
  throw new DomainError(
    'INTEGRATION_INBOUND_SOURCE_NOT_COMMISSIONED',
    'No source-bound inbound integration identity is commissioned for this source',
    403,
  );
}

function requireSessionPrincipal(request: FastifyRequest): Principal {
  if (!request.principal || request.principal.auth_type !== 'session') {
    throw new DomainError('USER_SESSION_REQUIRED', 'A user session is required', 403);
  }
  return request.principal;
}

function requirePrincipal(request: FastifyRequest): Principal {
  if (!request.principal) throw new DomainError('UNAUTHENTICATED', 'Authentication required', 401);
  return request.principal;
}

function safeEndpointOrigin(value: string): string {
  try {
    const endpoint = new URL(value);
    return endpoint.origin;
  } catch {
    // Request schema validation rejects malformed URLs. This branch prevents
    // an audit helper from ever copying an unvalidated endpoint into evidence.
    return 'invalid-endpoint';
  }
}

function requireDemoSessionDeviceBinding(
  principal: Principal,
  device: Device,
  config: AppConfig,
): void {
  if (config.demoOidcProvider && principal.admin_device_id !== device.id) {
    throw new DomainError(
      'SESSION_DEVICE_BINDING_REJECTED',
      'The authenticated client session is bound to another enrolled device',
      403,
    );
  }
}

function clientApplicationIsAuthorized(
  application: Application,
  policies: Policy[],
  identity: Identity,
  device: Device,
  config: AppConfig,
  principal: Principal,
): boolean {
  if (!application.vip_address) return false;
  const decision = evaluatePolicy({
    identity,
    device,
    application,
    policies,
    source_zone: config.tunnelBroker?.sourceZone ?? 'demo-tunnel',
    posture_state: device.posture_state,
    certificate_serial: device.certificate_serial,
    mfa: Boolean(principal.mfa_authenticated_at),
  });
  return decision.decision === 'allow'
    && typeof decision.policy_id === 'string'
    && decision.policy_id.length > 0;
}

function secureClientBinding(
  application: Application,
  gatewayRuntime: GatewayRuntimeState,
  runtimeReadiness: ExternalApplicationRuntimeReadiness,
): ApplicationAccessBinding {
  if (!application.vip_address) {
    throw new DomainError('APPLICATION_VIP_REQUIRED', 'Authorized application has no private VIP', 500);
  }
  const launchPort = application.listener_port === 443 ? '' : `:${application.listener_port}`;
  return {
    id: application.id,
    applicationId: application.id,
    displayName: application.name,
    launchUri: `https://${application.fqdn}${launchPort}/`,
    fqdn: application.fqdn,
    vip: application.vip_address,
    protocol: application.listener_protocol,
    port: application.listener_port,
    policyGeneration: gatewayRuntime.policy_generation,
    firewallGeneration: gatewayRuntime.firewall_generation,
    state: runtimeReadiness.ready ? 'available' : 'unavailable',
    unavailableReason: runtimeReadiness.ready ? null : runtimeReadiness.code,
    supportCode: runtimeReadiness.ready
      ? 'GATEWAY_READY_POLICY_MATCHED'
      : runtimeReadiness.code,
  };
}

async function loadExternalRuntimeSnapshots(
  store: ControlPlaneStore,
  config: AppConfig,
): Promise<ExternalApplicationRuntimeSnapshots> {
  if (!config.externalApplicationRuntime) return { hexshield: null, hexdns: null };
  const [hexshield, hexdns] = await Promise.all([
    store.getIntegrationSnapshot('hexshield'),
    config.externalApplicationRuntime.requireHexDns
      ? store.getIntegrationSnapshot('hexdns')
      : Promise.resolve(null),
  ]);
  return { hexshield, hexdns };
}

function acceptingGatewayRuntime(
  config: AppConfig,
  states: GatewayRuntimeState[],
  atMs: number,
): GatewayRuntimeState | null {
  const endpoints = config.tunnelBroker?.gatewayEndpoints;
  if (!endpoints || endpoints.length === 0) return null;
  const stateCounts = new Map<string, number>();
  const byGatewayId = new Map<string, GatewayRuntimeState>();
  for (const state of states) {
    stateCounts.set(state.gateway_id, (stateCounts.get(state.gateway_id) ?? 0) + 1);
    byGatewayId.set(state.gateway_id, state);
  }
  return endpoints
    .map((endpoint, order) => ({
      state: (stateCounts.get(endpoint.gatewayId) ?? 0) === 1
        ? byGatewayId.get(endpoint.gatewayId) ?? null
        : null,
      gatewayId: endpoint.gatewayId,
      order,
    }))
    .filter((candidate): candidate is { state: GatewayRuntimeState; gatewayId: string; order: number } => (
      gatewayRuntimeIsAccepting(candidate.state, atMs, candidate.gatewayId)
    ))
    .sort((left, right) => {
      const leftLoad = left.state.active_sessions / left.state.maximum_sessions;
      const rightLoad = right.state.active_sessions / right.state.maximum_sessions;
      return leftLoad - rightLoad || left.order - right.order;
    })[0]?.state ?? null;
}

function gatewayRuntimeIsAccepting(
  state: GatewayRuntimeState | null,
  atMs: number,
  expectedGatewayId: string,
): state is GatewayRuntimeState {
  if (
    !state
    || state.gateway_id !== expectedGatewayId
    || state.desired_state !== 'active'
    || state.reported_state !== 'ready'
    || !state.reported_accepting_new_sessions
    || !Number.isSafeInteger(state.active_sessions)
    || state.active_sessions < 0
    || !Number.isSafeInteger(state.maximum_sessions)
    || state.maximum_sessions < 1
    || state.active_sessions >= state.maximum_sessions
    || !Number.isSafeInteger(state.policy_generation)
    || state.policy_generation <= 0
    || !Number.isSafeInteger(state.policy_epoch)
    || state.policy_epoch <= 0
    || !Number.isSafeInteger(state.firewall_generation)
    || state.firewall_generation !== state.policy_generation
    || typeof state.service_token_id !== 'string'
    || !CANONICAL_UUID_PATTERN.test(state.service_token_id)
    || state.last_heartbeat_at === null
    || state.lease_expires_at === null
  ) {
    return false;
  }
  const lastHeartbeatAt = Date.parse(state.last_heartbeat_at);
  const leaseExpiresAt = Date.parse(state.lease_expires_at);
  return Number.isFinite(lastHeartbeatAt)
    && Number.isFinite(leaseExpiresAt)
    && lastHeartbeatAt <= atMs
    && leaseExpiresAt > lastHeartbeatAt
    && leaseExpiresAt > atMs;
}
