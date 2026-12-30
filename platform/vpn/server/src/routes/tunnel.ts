import { createHash } from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { canonicalJson } from '../audit/canonical.js';
import type { AuditService } from '../audit/service.js';
import type { AppConfig } from '../config.js';
import { isUsableIpv4HostInCidr } from '../domain/ipv4-cidr.js';
import {
  createGatewayPolicyEnvelope,
  gatewayPolicyTupleDigest,
  normalizeGatewayPolicyTuples,
  verifyGatewayPolicyEnvelopeSignature,
} from '../domain/gateway-policy-snapshot.js';
import {
  gatewayPolicyRevalidationDeadline,
  sessionMatchesDeployment,
} from '../domain/gateway-policy-revalidation.js';
import { hasCompletePublishedApplicationManifest } from '../domain/application-manifest.js';
import {
  DEFAULT_DEVICE_POSTURE_MAX_AGE_SECONDS,
  evaluateDevicePostureFreshness,
  type DevicePostureFreshness,
} from '../domain/device-posture-freshness.js';
import { evaluatePolicy } from '../domain/policy.js';
import {
  externalApplicationRuntimeReadiness,
  type ExternalApplicationRuntimeSnapshots,
} from '../domain/external-application-runtime.js';
import {
  issueTunnelAssertion,
  issueTunnelAssertionV2,
  normalizeCertificateThumbprintSha256,
  tunnelClientNonceDigest,
  verifyTunnelAssertion,
} from '../domain/tunnel-assertion.js';
import { commandMlDsa65Provider } from '../domain/ml-dsa65-command-provider.js';
import { DomainError } from '../errors.js';
import type { AuthGuard } from '../http/auth-guard.js';
import { peerThumbprint } from '../http/mtls-peer.js';
import {
  IdParamsSchema,
  GatewayDesiredStateBodySchema,
  GatewayIdParamsSchema,
  GatewayRuntimeHeartbeatBodySchema,
  IssueTunnelAssertionBodySchema,
  RedeemTunnelAssertionBodySchema,
  TunnelRevocationQuerySchema,
  TunnelRevocationPageSchema,
  TunnelSessionAdminTerminateBodySchema,
  TunnelSessionGatewayTerminateBodySchema,
  TunnelSessionQuerySchema,
  UpsertDeviceTunnelCredentialBodySchema,
  type IdParams,
  type GatewayDesiredStateBody,
  type GatewayIdParams,
  type GatewayRuntimeHeartbeatBody,
  type IssueTunnelAssertionBody,
  type RedeemTunnelAssertionBody,
  type TunnelRevocationQueryBody,
  type TunnelRevocationPageBody,
  type TunnelSessionAdminTerminateBody,
  type TunnelSessionGatewayTerminateBody,
  type TunnelSessionQuery,
  type UpsertDeviceTunnelCredentialBody,
} from '../schemas.js';
import type { ControlPlaneStore } from '../store/types.js';
import {
  inspectRecentAcceptedDevicePosture,
  postureFreshnessError,
  requireRecentAcceptedDevicePosture,
} from './device-posture-authorization.js';
import type {
  GatewayPolicySnapshotRecord,
  GatewayPolicyTuple,
  GatewayRuntimeState,
  JsonObject,
  Principal,
  TunnelSession,
  TunnelSessionTransportMetadata,
} from '../types.js';

interface Dependencies {
  config: AppConfig;
  store: ControlPlaneStore;
  audit: AuditService;
  guard: AuthGuard;
}

const MAX_MFA_AGE_MS = 8 * 60 * 60 * 1000;
const TUNNEL_RATE_LIMITS_PER_MINUTE = Object.freeze({
  assertionIssue: 20,
  assertionRedeem: 6_000,
  heartbeat: 1_200,
  terminate: 240,
  revocationPoll: 240,
  policyFetch: 120,
  gatewayHeartbeat: 120,
  endpointDiscovery: 120,
});
const GATEWAY_POLICY_ETAG_PATTERN = /^"st-gateway-policy-([1-9][0-9]*)"$/u;
const MAX_GATEWAY_POLICY_CACHE_ENTRIES = 256;
const GATEWAY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/u;
const REVOCATION_REASON_PATTERN = /^[a-z][a-z0-9_]{0,63}$/u;
const AUTHENTICATION_METHOD_PATTERN = /^[a-z][a-z0-9_-]{0,31}$/u;
const SOURCE_ZONE_PATTERN = /^[A-Za-z0-9._:-]{1,100}$/u;
const CANONICAL_UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const CANONICAL_IPV4_PATTERN =
  /^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]?|0)\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]?|0)$/u;
const CANONICAL_UTC_TIMESTAMP_PATTERN =
  /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/u;
const STRONGSWAN_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const STRONGSWAN_SPI_PATTERN = /^[A-Fa-f0-9]{16}$/u;
const STRONGSWAN_SECURITY_PROFILE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/u;
const DEFAULT_TUNNEL_TRANSPORT: TunnelSessionTransportMetadata = Object.freeze({
  protocol: 'strongswan-ikev2',
  ike_sa_id: null,
  child_sa_id: null,
  ike_spi_i: null,
  ike_spi_r: null,
  xfrm_interface_id: null,
  xfrm_interface_name: 'stxfrm0',
  negotiated_proposal: null,
  security_profile_id: 'ikev2-classical-p384-aes256gcm-sha384-v1',
  pqc: Object.freeze({
    profile: 'classical',
    additional_key_exchange: null,
    downgrade_rejected: false,
  }),
});

function requireExactTunnelTransportEvidence(transport: TunnelSessionTransportMetadata): void {
  const hybrid = transport.pqc.profile === 'hybrid-pqc';
  const validHybrid = hybrid
    && transport.pqc.additional_key_exchange === 'ML-KEM-768'
    && transport.pqc.downgrade_rejected === true
    && transport.security_profile_id === 'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1'
    && transport.negotiated_proposal !== null
    && transport.negotiated_proposal.toUpperCase().includes('AES_GCM_16_256')
    && transport.negotiated_proposal.toUpperCase().includes('CURVE_25519');
  const validClassical = !hybrid
    && transport.pqc.additional_key_exchange === null
    && transport.pqc.downgrade_rejected === false
    && transport.security_profile_id === 'ikev2-classical-p384-aes256gcm-sha384-v1';
  if (!validHybrid && !validClassical) {
    throw new DomainError(
      'TUNNEL_TRANSPORT_EVIDENCE_REJECTED',
      'Tunnel transport evidence does not match an approved exact security profile.',
      422,
    );
  }
}

interface GatewayPolicyCacheEntry {
  etag: string;
  generation: number;
  expiresAt: string;
  epoch: number;
  revalidationDeadlineMs: number;
}

function exactGatewayPolicyCondition(value: string | string[] | undefined): string | null {
  if (value === undefined) return null;
  if (Array.isArray(value)) {
    throw new DomainError(
      'INVALID_IF_NONE_MATCH',
      'If-None-Match must contain exactly one strong gateway-policy ETag',
      400,
    );
  }
  const match = GATEWAY_POLICY_ETAG_PATTERN.exec(value);
  if (!match || !Number.isSafeInteger(Number(match[1]))) {
    throw new DomainError(
      'INVALID_IF_NONE_MATCH',
      'If-None-Match must contain exactly one strong gateway-policy ETag',
      400,
    );
  }
  return value;
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

type MfaSessionPrincipal = Principal & {
  session_id: string;
  auth_epoch: number;
  authentication_methods: string[];
  mfa_authenticated_at: string;
};

function requireSessionPrincipal(principal: Principal | null): MfaSessionPrincipal {
  if (
    principal?.auth_type !== 'session'
    || !principal.session_id
    || principal.auth_epoch === undefined
    || !principal.authentication_methods
    || !principal.mfa_authenticated_at
  ) {
    throw new DomainError('MFA_SESSION_REQUIRED', 'A current named user session with MFA is required', 403);
  }
  if (
    !principal.authentication_methods.includes('otp')
    && !principal.authentication_methods.includes('totp')
    && !principal.authentication_methods.includes('webauthn')
    && !principal.authentication_methods.includes('smartcard')
  ) {
    throw new DomainError('MFA_SESSION_REQUIRED', 'A current named user session with MFA is required', 403);
  }
  const mfaTime = new Date(principal.mfa_authenticated_at);
  if (!Number.isFinite(mfaTime.getTime()) || Date.now() - mfaTime.getTime() > MAX_MFA_AGE_MS) {
    throw new DomainError('MFA_FRESHNESS_REQUIRED', 'MFA is too old; authenticate again', 403);
  }
  return principal as MfaSessionPrincipal;
}

function requireDemoSessionDeviceBinding(
  principal: MfaSessionPrincipal,
  deviceId: string,
  config: AppConfig,
): void {
  if (config.demoOidcProvider && principal.admin_device_id !== deviceId) {
    throw new DomainError(
      'SESSION_DEVICE_BINDING_REJECTED',
      'The authenticated client session is bound to another enrolled device',
      403,
    );
  }
}

function hasActiveTimeWindow(notBefore: string, notAfter: string, nowMs = Date.now()): boolean {
  const notBeforeMs = Date.parse(notBefore);
  const notAfterMs = Date.parse(notAfter);
  return Number.isFinite(notBeforeMs)
    && Number.isFinite(notAfterMs)
    && notBeforeMs <= nowMs
    && nowMs < notAfterMs;
}

function validateCredentialState(input: UpsertDeviceTunnelCredentialBody): void {
  const notBeforeMs = Date.parse(input.not_before);
  const notAfterMs = Date.parse(input.not_after);
  if (!Number.isFinite(notBeforeMs) || !Number.isFinite(notAfterMs) || notAfterMs <= notBeforeMs) {
    throw new DomainError('INVALID_CERTIFICATE_STATE', 'Credential not_after must be later than not_before', 422);
  }
  if ((input.status === 'active') !== (input.revoked_at === null)) {
    throw new DomainError(
      'INVALID_CERTIFICATE_STATE',
      'Active credentials must not have revoked_at; revoked/replaced credentials require it',
      422,
    );
  }
}

function requireGatewayPrincipal(principal: Principal | null, gatewayId?: string): Principal & {
  auth_type: 'service';
  gateway_id: string;
  mtls_certificate_thumbprint_sha256: string;
  service_token_expires_at: string;
} {
  if (
    principal?.auth_type !== 'service'
    || !principal.gateway_id
    || !principal.mtls_certificate_thumbprint_sha256
    || !principal.service_token_expires_at
  ) {
    throw new DomainError('GATEWAY_SERVICE_REQUIRED', 'A gateway-bound service credential is required', 403);
  }
  if (gatewayId !== undefined && principal.gateway_id !== gatewayId) {
    throw new DomainError('GATEWAY_BINDING_MISMATCH', 'The service credential is bound to another gateway', 403);
  }
  return principal as Principal & {
    auth_type: 'service';
    gateway_id: string;
    mtls_certificate_thumbprint_sha256: string;
    service_token_expires_at: string;
  };
}

function requireNamedAdministrator(principal: Principal | null): Principal & { auth_type: 'session' } {
  if (principal?.auth_type !== 'session') {
    throw new DomainError('HUMAN_APPROVAL_REQUIRED', 'A named administrator session is required', 403);
  }
  return principal as Principal & { auth_type: 'session' };
}

function gatewayRuntimeIsAccepting(
  state: GatewayRuntimeState | null,
  atMs = Date.now(),
  expectedGatewayId?: string,
): state is GatewayRuntimeState {
  if (
    !state
    || (expectedGatewayId !== undefined && state.gateway_id !== expectedGatewayId)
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

function indexGatewayRuntimeStates(states: GatewayRuntimeState[]): {
  byGatewayId: Map<string, GatewayRuntimeState>;
  duplicateGatewayIds: Set<string>;
} {
  const byGatewayId = new Map<string, GatewayRuntimeState>();
  const duplicateGatewayIds = new Set<string>();
  for (const state of states) {
    if (byGatewayId.has(state.gateway_id)) {
      duplicateGatewayIds.add(state.gateway_id);
      continue;
    }
    byGatewayId.set(state.gateway_id, state);
  }
  return { byGatewayId, duplicateGatewayIds };
}

function requireValidGatewayHeartbeat(body: GatewayRuntimeHeartbeatBody, configuredMaximumSessions: number): void {
  if (body.maximum_sessions !== configuredMaximumSessions) {
    throw new DomainError(
      'GATEWAY_CAPACITY_MISMATCH',
      'maximum_sessions does not match the commissioned gateway capacity',
      422,
    );
  }
  if (body.active_sessions > body.maximum_sessions) {
    throw new DomainError(
      'INVALID_GATEWAY_CAPACITY',
      'active_sessions must not exceed maximum_sessions',
      422,
    );
  }
  if (body.firewall_generation > body.policy_generation) {
    throw new DomainError(
      'INVALID_GATEWAY_GENERATION',
      'firewall_generation must not be ahead of policy_generation',
      422,
    );
  }
  if (
    body.reported_state === 'ready'
    && (
      body.policy_generation <= 0
      || body.policy_epoch <= 0
      || body.firewall_generation !== body.policy_generation
    )
  ) {
    throw new DomainError(
      'UNSAFE_GATEWAY_READINESS',
      'A gateway may report ready only when its exact policy generation and signed policy epoch are applied',
      422,
    );
  }
  if (
    body.accepting_new_sessions
    && (
      body.reported_state !== 'ready'
      || body.policy_generation <= 0
      || body.policy_epoch <= 0
      || body.firewall_generation !== body.policy_generation
      || body.active_sessions >= body.maximum_sessions
    )
  ) {
    throw new DomainError(
      'UNSAFE_GATEWAY_READINESS',
      'A gateway may accept new sessions only when ready, below capacity, and its exact policy generation and signed policy epoch are applied',
      422,
    );
  }
}

async function requireAcceptingGateway(
  store: ControlPlaneStore,
  gatewayId: string,
): Promise<GatewayRuntimeState> {
  const state = await store.getGatewayRuntimeState(gatewayId);
  if (!gatewayRuntimeIsAccepting(state, Date.now(), gatewayId)) {
    throw new DomainError(
      'GATEWAY_NOT_ACCEPTING',
      'The selected gateway is unavailable, stale, draining, full, or has not confirmed firewall application',
      503,
    );
  }
  return state;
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

async function requireExternalApplicationRuntime(
  store: ControlPlaneStore,
  config: AppConfig,
  application: NonNullable<Awaited<ReturnType<ControlPlaneStore['getApplication']>>>,
  evaluatedAtMs: number,
): Promise<void> {
  const readiness = externalApplicationRuntimeReadiness(
    application,
    config.externalApplicationRuntime,
    await loadExternalRuntimeSnapshots(store, config),
    evaluatedAtMs,
  );
  if (!readiness.ready) {
    throw new DomainError(
      'APPLICATION_EXTERNAL_RUNTIME_NOT_READY',
      'HexShield or HexDNS has not confirmed this application is live and safe for tunnel admission',
      503,
      { application_id: application.id, reason: readiness.code },
    );
  }
}

function gatewaySessionResponse(session: Awaited<ReturnType<ControlPlaneStore['getTunnelSession']>> & object) {
  validateGatewaySessionResponseRecord(session as TunnelSession);
  return {
    session_id: session.id,
    assertion_id: session.assertion_id,
    identity_id: session.identity_id,
    user_auth_epoch: session.user_auth_epoch,
    device_id: session.device_id,
    application_id: session.application_id,
    certificate_thumbprint_sha256: session.certificate_thumbprint_sha256,
    tunnel_instance_id: session.tunnel_instance_id,
    tunnel_ip: session.tunnel_ip,
    gateway_id: session.gateway_id,
    authentication_methods: session.authentication_methods,
    mfa_authenticated_at: session.mfa_authenticated_at,
    policy_generation: session.policy_generation,
    source_zone: session.source_zone,
    status: session.status,
    started_at: session.started_at,
    authorization_expires_at: session.authorization_expires_at,
    lease_expires_at: session.lease_expires_at,
    transport: tunnelTransportResponse(session as TunnelSession),
    version: session.version,
  };
}

function tunnelTransportResponse(session: TunnelSession): TunnelSessionTransportMetadata {
  const transport = session.transport ?? DEFAULT_TUNNEL_TRANSPORT;
  const reject = (reason: string): never => {
    throw new DomainError('INVALID_TUNNEL_SESSION_RESPONSE', 'Tunnel transport metadata is invalid', 500, {
      reason,
      gateway_id: typeof session.gateway_id === 'string' ? session.gateway_id : undefined,
      session_id: typeof session.id === 'string' ? session.id : undefined,
    });
  };
  if (
    transport.protocol !== 'strongswan-ikev2'
    || (transport.ike_sa_id !== null && !STRONGSWAN_ID_PATTERN.test(transport.ike_sa_id))
    || (transport.child_sa_id !== null && !STRONGSWAN_ID_PATTERN.test(transport.child_sa_id))
    || (transport.ike_spi_i !== null && !STRONGSWAN_SPI_PATTERN.test(transport.ike_spi_i))
    || (transport.ike_spi_r !== null && !STRONGSWAN_SPI_PATTERN.test(transport.ike_spi_r))
    || (
      transport.xfrm_interface_id !== null
      && (
        !Number.isSafeInteger(transport.xfrm_interface_id)
        || transport.xfrm_interface_id < 0
        || transport.xfrm_interface_id > 4_294_967_295
      )
    )
    || (
      transport.xfrm_interface_name !== null
      && !/^[A-Za-z0-9_.:-]{1,15}$/u.test(transport.xfrm_interface_name)
    )
    || (
      transport.negotiated_proposal !== null
      && !/^[A-Za-z0-9+_,.-]{3,256}$/u.test(transport.negotiated_proposal)
    )
    || !STRONGSWAN_SECURITY_PROFILE_PATTERN.test(transport.security_profile_id)
    || (
      transport.pqc.profile !== 'classical'
      && transport.pqc.profile !== 'hybrid-pqc'
    )
    || typeof transport.pqc.downgrade_rejected !== 'boolean'
    || (
      transport.pqc.additional_key_exchange !== null
      && !/^[A-Za-z0-9._:-]{3,64}$/u.test(transport.pqc.additional_key_exchange)
    )
  ) {
    reject('transport_binding_invalid');
  }
  if (
    transport.pqc.profile === 'hybrid-pqc'
    && (
      transport.pqc.additional_key_exchange !== 'ML-KEM-768'
      || transport.pqc.downgrade_rejected !== true
      || transport.security_profile_id !== 'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1'
      || transport.negotiated_proposal === null
      || !transport.negotiated_proposal.toUpperCase().includes('AES_GCM_16_256')
      || !transport.negotiated_proposal.toUpperCase().includes('CURVE_25519')
    )
  ) {
    reject('hybrid_pqc_exact_evidence_required');
  }
  if (
    transport.pqc.profile === 'classical'
    && (
      transport.pqc.additional_key_exchange !== null
      || transport.pqc.downgrade_rejected !== false
      || transport.security_profile_id !== 'ikev2-classical-p384-aes256gcm-sha384-v1'
    )
  ) {
    reject('classical_transport_evidence_inconsistent');
  }
  return transport;
}

function validateGatewaySessionResponseRecord(session: TunnelSession) {
  const reject = (reason: string): never => {
    throw new DomainError('INVALID_TUNNEL_SESSION_RESPONSE', 'Tunnel session record is invalid', 500, {
      reason,
      gateway_id: typeof session.gateway_id === 'string' ? session.gateway_id : undefined,
      session_id: typeof session.id === 'string' ? session.id : undefined,
    });
  };
  const requiredUuidFields = [
    ['id', session.id],
    ['assertion_id', session.assertion_id],
    ['identity_id', session.identity_id],
    ['device_id', session.device_id],
    ['application_id', session.application_id],
    ['tunnel_instance_id', session.tunnel_instance_id],
  ] as const;
  for (const [name, value] of requiredUuidFields) {
    if (typeof value !== 'string' || !CANONICAL_UUID_PATTERN.test(value)) reject(`${name}_invalid`);
  }
  if (
    typeof session.gateway_id !== 'string'
    || !GATEWAY_ID_PATTERN.test(session.gateway_id)
    || typeof session.certificate_thumbprint_sha256 !== 'string'
    || !/^[a-f0-9]{64}$/u.test(session.certificate_thumbprint_sha256)
    || typeof session.tunnel_ip !== 'string'
    || !CANONICAL_IPV4_PATTERN.test(session.tunnel_ip)
    || typeof session.source_zone !== 'string'
    || !SOURCE_ZONE_PATTERN.test(session.source_zone)
    || !['active', 'terminated', 'expired'].includes(session.status)
  ) {
    reject('binding_fields_invalid');
  }
  if (
    !Number.isSafeInteger(session.user_auth_epoch)
    || session.user_auth_epoch < 1
    || !Number.isSafeInteger(session.policy_generation)
    || session.policy_generation < 1
    || !Number.isSafeInteger(session.version)
    || session.version < 1
  ) {
    reject('integer_fields_invalid');
  }
  if (
    !Array.isArray(session.authentication_methods)
    || session.authentication_methods.length < 1
    || session.authentication_methods.length > 8
  ) {
    reject('authentication_methods_invalid');
  }
  const methods = new Set<string>();
  for (const method of session.authentication_methods) {
    if (
      typeof method !== 'string'
      || !AUTHENTICATION_METHOD_PATTERN.test(method)
      || methods.has(method)
    ) {
      reject('authentication_methods_invalid');
    }
    methods.add(method);
  }
  if (
    !methods.has('otp')
    && !methods.has('totp')
    && !methods.has('webauthn')
    && !methods.has('smartcard')
  ) {
    reject('mfa_method_missing');
  }
  const timestamps = [
    ['mfa_authenticated_at', session.mfa_authenticated_at],
    ['started_at', session.started_at],
    ['authorization_expires_at', session.authorization_expires_at],
    ['lease_expires_at', session.lease_expires_at],
  ] as const;
  const parsed = new Map<string, number>();
  for (const [name, value] of timestamps) {
    if (
      typeof value !== 'string'
      || !CANONICAL_UTC_TIMESTAMP_PATTERN.test(value)
      || !Number.isFinite(Date.parse(value))
      || new Date(Date.parse(value)).toISOString() !== value
    ) {
      reject(`${name}_invalid`);
    }
    parsed.set(name, Date.parse(value));
  }
  if (
    parsed.get('mfa_authenticated_at')! > parsed.get('started_at')!
    || parsed.get('started_at')! > parsed.get('lease_expires_at')!
    || parsed.get('lease_expires_at')! > parsed.get('authorization_expires_at')!
  ) {
    reject('timestamp_order_invalid');
  }
}

function validateTunnelRevocationPage(
  value: unknown,
  gatewayId: string,
  afterSequence: number,
  pageSize: number,
): TunnelRevocationPageBody {
  const reject = (reason: string): never => {
    throw new DomainError('INVALID_TUNNEL_REVOCATION_PAGE', 'Tunnel revocation stream is invalid', 500, {
      reason,
      gateway_id: gatewayId,
    });
  };
  const requireExactKeys = (
    object: Record<string, unknown>,
    expected: readonly string[],
    reason: string,
  ) => {
    const actual = Object.keys(object).sort();
    const sortedExpected = [...expected].sort();
    if (
      actual.length !== sortedExpected.length
      || actual.some((key, index) => key !== sortedExpected[index])
    ) {
      reject(reason);
    }
  };
  if (typeof value !== 'object' || value === null || Array.isArray(value)) reject('page_not_object');
  const page = value as Record<string, unknown> & { items?: unknown; next_sequence?: unknown };
  requireExactKeys(page, ['items', 'next_sequence'], 'page_shape_invalid');
  const candidateItems = page.items;
  const candidateNextSequence = page.next_sequence;
  if (!Array.isArray(candidateItems) || candidateItems.length > pageSize) reject('items_invalid');
  if (
    typeof candidateNextSequence !== 'number'
    || !Number.isSafeInteger(candidateNextSequence)
    || candidateNextSequence < afterSequence
  ) {
    reject('next_sequence_invalid');
  }
  const pageItems = candidateItems as unknown[];
  const nextSequence = candidateNextSequence as number;
  if (pageItems.length === 0 && nextSequence !== afterSequence) {
    reject('empty_page_advanced_cursor');
  }

  let previousSequence = afterSequence;
  const items = pageItems.map((item: unknown) => {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) reject('event_not_object');
    const event = item as Record<string, unknown>;
    requireExactKeys(
      event,
      ['gateway_id', 'occurred_at', 'reason', 'sequence', 'session_id', 'tunnel_ip'],
      'event_shape_invalid',
    );
    const eventSequence = event.sequence;
    const eventGatewayId = event.gateway_id;
    const eventSessionId = event.session_id;
    const eventTunnelIp = event.tunnel_ip;
    const eventReason = event.reason;
    const eventOccurredAt = event.occurred_at;
    if (
      typeof eventSequence !== 'number'
      || !Number.isSafeInteger(eventSequence)
      || eventSequence <= previousSequence
      || eventSequence > nextSequence
    ) {
      reject('event_sequence_invalid');
    }
    if (typeof eventGatewayId !== 'string' || eventGatewayId !== gatewayId) {
      reject('event_gateway_mismatch');
    }
    if (
      typeof eventSessionId !== 'string'
      || !CANONICAL_UUID_PATTERN.test(eventSessionId)
    ) {
      reject('event_session_id_invalid');
    }
    if (
      typeof eventTunnelIp !== 'string'
      || eventTunnelIp.length > 15
      || !CANONICAL_IPV4_PATTERN.test(eventTunnelIp)
    ) {
      reject('event_tunnel_ip_invalid');
    }
    if (typeof eventReason !== 'string' || !REVOCATION_REASON_PATTERN.test(eventReason)) {
      reject('event_reason_invalid');
    }
    if (
      typeof eventOccurredAt !== 'string'
      || !CANONICAL_UTC_TIMESTAMP_PATTERN.test(eventOccurredAt)
      || Number.isNaN(Date.parse(eventOccurredAt))
      || new Date(Date.parse(eventOccurredAt)).toISOString() !== eventOccurredAt
    ) {
      reject('event_occurred_at_invalid');
    }
    const validatedSequence = eventSequence as number;
    const validatedSessionId = eventSessionId as string;
    const validatedGatewayId = eventGatewayId as string;
    const validatedTunnelIp = eventTunnelIp as string;
    const validatedReason = eventReason as string;
    const validatedOccurredAt = eventOccurredAt as string;
    previousSequence = validatedSequence;
    return {
      sequence: validatedSequence,
      session_id: validatedSessionId,
      gateway_id: validatedGatewayId,
      tunnel_ip: validatedTunnelIp,
      reason: validatedReason,
      occurred_at: validatedOccurredAt,
    };
  });
  if (nextSequence < previousSequence) reject('cursor_regressed');
  return { items, next_sequence: nextSequence };
}

async function gatewayPolicyState(
  transaction: ControlPlaneStore,
  gatewayId: string,
  protectedNetwork: NonNullable<AppConfig['tunnelBroker']>['gatewayProtectedNetworks'][string],
  protectedDnsServer: string,
  gatewayServiceTokenExpiresAt: string,
  evaluatedAt: Date,
  devicePostureMaxAgeSeconds: number,
  config: AppConfig,
): Promise<{ tuples: GatewayPolicyTuple[]; revalidationDeadlineMs: number }> {
  const material = await transaction.getGatewayPolicyMaterial(gatewayId);
  const externalSnapshots = await loadExternalRuntimeSnapshots(transaction, config);
  const identities = new Map(material.identities.map((identity) => [identity.id, identity]));
  const devices = new Map(material.devices.map((device) => [device.id, device]));
  const credentials = new Map(material.credentials.map((credential) => [credential.device_id, credential]));
  const applications = new Map(material.applications.map((application) => [application.id, application]));
  const policies = new Map<string, typeof material.policies>();
  for (const policy of material.policies) {
    const current = policies.get(policy.application_id) ?? [];
    current.push(policy);
    policies.set(policy.application_id, current);
  }
  const tuples = new Map<string, GatewayPolicyTuple>();
  const postureReports = new Map<string, ReturnType<ControlPlaneStore['getLatestDevicePostureReport']>>();
  let postureRevalidationDeadlineMs = Number.POSITIVE_INFINITY;
  let externalRevalidationDeadlineMs = Number.POSITIVE_INFINITY;
  for (const session of material.sessions) {
    const identity = identities.get(session.identity_id) ?? null;
    const device = devices.get(session.device_id) ?? null;
    const credential = credentials.get(session.device_id) ?? null;
    const application = applications.get(session.application_id) ?? null;
    if (
      !credential
      || credential.status !== 'active'
      || credential.revoked_at !== null
      || credential.certificate_thumbprint_sha256 !== session.certificate_thumbprint_sha256
    ) continue;
    let reportPromise = postureReports.get(session.device_id);
    if (!reportPromise) {
      reportPromise = transaction.getLatestDevicePostureReport(session.device_id);
      postureReports.set(session.device_id, reportPromise);
    }
    const report = await reportPromise;
    const freshness = evaluateDevicePostureFreshness(
      report,
      session.certificate_thumbprint_sha256,
      Math.max(evaluatedAt.getTime(), Date.now()),
      devicePostureMaxAgeSeconds,
    );
    if (!freshness.fresh || freshness.expiresAtMs === null) continue;
    postureRevalidationDeadlineMs = Math.min(
      postureRevalidationDeadlineMs,
      freshness.expiresAtMs,
    );
    const mfa = session.authentication_methods.some((method) => (
      method === 'otp' || method === 'totp' || method === 'webauthn' || method === 'smartcard'
    ));
    const decision = evaluatePolicy({
      identity,
      device,
      application,
      policies: application ? policies.get(application.id) ?? [] : [],
      source_zone: session.source_zone,
      posture_state: device?.posture_state ?? 'unknown',
      certificate_serial: device?.certificate_serial ?? '',
      mfa,
      now: evaluatedAt,
    });
    if (decision.decision !== 'allow' || !application || !sessionMatchesDeployment(session, application)) continue;
    // A malformed or unpublished bound application fails closed for this
    // session. A session is never evaluated against any other application.
    if (
      !hasCompletePublishedApplicationManifest(application)
      || !application.vip_address
      || !isUsableIpv4HostInCidr(application.vip_address, protectedNetwork)
    ) continue;
    const externalReadiness = externalApplicationRuntimeReadiness(
      application,
      config.externalApplicationRuntime,
      externalSnapshots,
      evaluatedAt.getTime(),
    );
    if (!externalReadiness.ready) continue;
    externalRevalidationDeadlineMs = Math.min(
      externalRevalidationDeadlineMs,
      externalReadiness.revalidationDeadlineMs,
    );
    const tuple: GatewayPolicyTuple = {
      sourceIp: session.tunnel_ip,
      destinationIp: application.vip_address,
      protocol: application.listener_protocol,
      destinationPort: application.listener_port,
    };
    tuples.set(
      `${tuple.sourceIp}|${tuple.destinationIp}|${tuple.protocol}|${tuple.destinationPort}`,
      tuple,
    );
    for (const protocol of ['tcp', 'udp'] as const) {
      const dnsTuple: GatewayPolicyTuple = {
        sourceIp: session.tunnel_ip,
        destinationIp: protectedDnsServer,
        protocol,
        destinationPort: 53,
      };
      tuples.set(
        `${dnsTuple.sourceIp}|${dnsTuple.destinationIp}|${dnsTuple.protocol}|${dnsTuple.destinationPort}`,
        dnsTuple,
      );
    }
  }
  try {
    return {
      tuples: normalizeGatewayPolicyTuples([...tuples.values()]),
      revalidationDeadlineMs: Math.min(
        gatewayPolicyRevalidationDeadline(
          material,
          gatewayServiceTokenExpiresAt,
          evaluatedAt,
        ),
        postureRevalidationDeadlineMs,
        externalRevalidationDeadlineMs,
      ),
    };
  } catch {
    throw new DomainError(
      'FIREWALL_POLICY_INVALID',
      'Current application and tunnel address families cannot produce a safe firewall policy',
      503,
    );
  }
}

function setGatewayPolicyHeaders(
  reply: FastifyReply,
  etag: string,
  generation: number,
  expiresAt: string,
): void {
  void reply.header('ETag', etag);
  void reply.header('Cache-Control', 'private, no-cache, must-revalidate');
  void reply.header('X-ST-Policy-Generation', String(generation));
  void reply.header('X-ST-Policy-Expires-At', expiresAt);
}

function signedGatewayPolicyPayload(envelope: { payload?: unknown }): JsonObject | null {
  if (typeof envelope.payload !== 'string' || envelope.payload.length === 0) return null;
  try {
    const payload = JSON.parse(Buffer.from(envelope.payload, 'base64url').toString('utf8')) as unknown;
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
    return payload as JsonObject;
  } catch {
    return null;
  }
}

function signedGatewayPolicyEpoch(envelope: { payload?: unknown }): number | null {
  const payload = signedGatewayPolicyPayload(envelope);
  if (!payload) return null;
  return Number.isSafeInteger(payload.policyEpoch) && Number(payload.policyEpoch) >= 1
    ? Number(payload.policyEpoch)
    : null;
}

function reusableGatewayPolicySnapshotIsCurrentAndAuthentic(input: {
  snapshot: GatewayPolicySnapshotRecord;
  gatewayId: string;
  tupleSha256: string;
  policyEpoch: number;
  signingKeyId: string;
  signingPublicKeyPem: string;
}): boolean {
  if (input.snapshot.signing_key_id !== input.signingKeyId) return false;
  if (input.snapshot.envelope.keyId !== input.signingKeyId) return false;
  if (!verifyGatewayPolicyEnvelopeSignature(input.snapshot.envelope, input.signingPublicKeyPem)) return false;
  const payload = signedGatewayPolicyPayload(input.snapshot.envelope);
  if (!payload) return false;
  if (payload.gatewayId !== input.gatewayId || payload.gatewayId !== input.snapshot.gateway_id) return false;
  if (payload.generation !== input.snapshot.generation) return false;
  if (signedGatewayPolicyEpoch(input.snapshot.envelope) !== input.policyEpoch) return false;
  if (payload.issuedAt !== input.snapshot.issued_at) return false;
  if (payload.expiresAt !== input.snapshot.expires_at) return false;
  if (payload.schemaVersion !== 1) return false;
  if (!Array.isArray(payload.tuples)) return false;
  try {
    const normalizedTuples = normalizeGatewayPolicyTuples(payload.tuples as unknown as GatewayPolicyTuple[]);
    return canonicalJson(payload.tuples) === canonicalJson(normalizedTuples)
      && gatewayPolicyTupleDigest(normalizedTuples) === input.tupleSha256
      && input.snapshot.tuple_sha256 === input.tupleSha256
      && input.snapshot.tuple_count === normalizedTuples.length;
  } catch {
    return false;
  }
}

export async function registerTunnelRoutes(app: FastifyInstance, deps: Dependencies): Promise<void> {
  const broker = deps.config.tunnelBroker;
  if (!broker) return;
  const devicePostureMaxAgeSeconds = broker.devicePostureMaxAgeSeconds
    ?? DEFAULT_DEVICE_POSTURE_MAX_AGE_SECONDS;
  const tunnelAssertionMlDsa65Provider = broker.tunnelAssertionSigning.format === 'v2'
    ? commandMlDsa65Provider(broker.tunnelAssertionSigning.mlDsa65ProviderCommand)
    : null;
  const gatewayPolicyCache = new Map<string, GatewayPolicyCacheEntry>();
  const gatewayPolicyCacheLimit = Math.max(
    1,
    Math.min(MAX_GATEWAY_POLICY_CACHE_ENTRIES, broker.gatewayIds.length),
  );
  const rememberGatewayPolicy = (gatewayId: string, entry: GatewayPolicyCacheEntry): void => {
    gatewayPolicyCache.delete(gatewayId);
    while (gatewayPolicyCache.size >= gatewayPolicyCacheLimit) {
      const oldest = gatewayPolicyCache.keys().next().value as string | undefined;
      if (oldest === undefined) break;
      gatewayPolicyCache.delete(oldest);
    }
    gatewayPolicyCache.set(gatewayId, entry);
  };
  const requireBoundGatewayMtls = async (request: FastifyRequest): Promise<void> => {
    const principal = requireGatewayPrincipal(request.principal);
    const presentedThumbprint = peerThumbprint(request, broker);
    if (presentedThumbprint !== principal.mtls_certificate_thumbprint_sha256) {
      throw new DomainError(
        'GATEWAY_MTLS_BINDING_MISMATCH',
        'The gateway service token is bound to another mTLS client certificate',
        403,
      );
    }
  };
  const sessionPostureFreshness = async (
    store: ControlPlaneStore,
    session: TunnelSession,
    evaluatedAtMs: number,
  ): Promise<DevicePostureFreshness> => {
    const credential = await store.getDeviceTunnelCredential(session.device_id);
    if (
      !credential
      || credential.status !== 'active'
      || credential.revoked_at !== null
      || credential.certificate_thumbprint_sha256 !== session.certificate_thumbprint_sha256
    ) {
      return { fresh: false, reason: 'certificate_binding_changed', expiresAtMs: null };
    }
    return (await inspectRecentAcceptedDevicePosture(
      store,
      session.device_id,
      session.certificate_thumbprint_sha256,
      evaluatedAtMs,
      devicePostureMaxAgeSeconds,
    )).freshness;
  };

  app.post<{ Body: GatewayRuntimeHeartbeatBody }>('/tunnel/gateways/heartbeat', {
    preHandler: [deps.guard.require('tunnel:heartbeat'), requireBoundGatewayMtls],
    schema: { body: GatewayRuntimeHeartbeatBodySchema },
    config: { rateLimit: { max: TUNNEL_RATE_LIMITS_PER_MINUTE.gatewayHeartbeat, timeWindow: '1 minute' } },
  }, async (request) => {
    const principal = requireGatewayPrincipal(request.principal);
    if (!broker.gatewayIds.includes(principal.gateway_id)) {
      throw new DomainError('UNKNOWN_GATEWAY', 'Service credential is bound to an unapproved gateway', 403);
    }
    requireValidGatewayHeartbeat(request.body, broker.gatewayMaximumSessions);
    const state = await deps.store.heartbeatGatewayRuntime({
      gateway_id: principal.gateway_id,
      service_token_id: principal.id,
      reported_state: request.body.reported_state,
      reported_accepting_new_sessions: request.body.accepting_new_sessions,
      active_sessions: request.body.active_sessions,
      maximum_sessions: request.body.maximum_sessions,
      policy_generation: request.body.policy_generation,
      policy_epoch: request.body.policy_epoch,
      firewall_generation: request.body.firewall_generation,
      lease_ttl_seconds: broker.gatewayRuntimeHeartbeatTtlSeconds,
    });
    if (!state) {
      throw new DomainError(
        'GATEWAY_CREDENTIAL_INACTIVE',
        'The gateway credential was revoked, expired, or rebound during heartbeat processing',
        403,
      );
    }
    return {
      gateway_id: state.gateway_id,
      desired_state: state.desired_state,
      effective_accepting_new_sessions: gatewayRuntimeIsAccepting(state, Date.now(), principal.gateway_id),
      lease_expires_at: state.lease_expires_at,
      heartbeat_sequence: state.heartbeat_sequence,
      control_version: state.control_version,
    };
  });

  app.get('/tunnel/endpoints', {
    preHandler: deps.guard.authenticate,
    config: { rateLimit: { max: TUNNEL_RATE_LIMITS_PER_MINUTE.endpointDiscovery, timeWindow: '1 minute' } },
  }, async (request) => {
    const principal = requireSessionPrincipal(request.principal);
    const thumbprint = peerThumbprint(request, broker);
    const credential = await deps.store.findDeviceTunnelCredentialByThumbprint(thumbprint);
    const now = Date.now();
    if (
      !credential
      || credential.status !== 'active'
      || credential.revoked_at !== null
      || !hasActiveTimeWindow(credential.not_before, credential.not_after, now)
    ) {
      throw new DomainError('DEVICE_NOT_ENROLLED', 'Device tunnel credential is not active', 403);
    }
    requireDemoSessionDeviceBinding(principal, credential.device_id, deps.config);
    const device = await deps.store.getDevice(credential.device_id);
    if (
      !device
      || device.status !== 'active'
      || device.posture_state !== 'compliant'
      || device.certificate_status !== 'valid'
      || device.certificate_revoked_at !== null
      || !hasActiveTimeWindow(device.certificate_not_before, device.certificate_not_after, now)
    ) {
      throw new DomainError(
        'DEVICE_SECURITY_STATE_INVALID',
        'The enrolled device is not active, compliant, and certificate-valid',
        403,
      );
    }
    await requireRecentAcceptedDevicePosture(
      deps.store,
      credential.device_id,
      credential.certificate_thumbprint_sha256,
      now,
      devicePostureMaxAgeSeconds,
    );
    const states = indexGatewayRuntimeStates(await deps.store.listGatewayRuntimeStates());
    const items = broker.gatewayEndpoints
      .map((endpoint, order) => ({
        endpoint,
        state: states.duplicateGatewayIds.has(endpoint.gatewayId)
          ? null
          : states.byGatewayId.get(endpoint.gatewayId) ?? null,
        order,
      }))
      .filter((candidate): candidate is {
        endpoint: (typeof broker.gatewayEndpoints)[number];
        state: GatewayRuntimeState;
        order: number;
      } => gatewayRuntimeIsAccepting(candidate.state, now, candidate.endpoint.gatewayId))
      .sort((left, right) => {
        const leftLoad = left.state.active_sessions / left.state.maximum_sessions;
        const rightLoad = right.state.active_sessions / right.state.maximum_sessions;
        return leftLoad - rightLoad || left.order - right.order;
      })
      .map(({ endpoint, state }) => ({
        gateway_id: endpoint.gatewayId,
        protocol: endpoint.protocol,
        host: endpoint.host,
        port: endpoint.port,
        nat_traversal_port: endpoint.protocol === 'ikev2' ? 4500 : null,
        security_profiles: endpoint.protocol === 'ikev2'
          ? [
              'ikev2-classical-p384-aes256gcm-sha384-v1',
              'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1',
            ]
          : [],
        active_sessions: state.active_sessions,
        maximum_sessions: state.maximum_sessions,
        policy_generation: state.policy_generation,
        policy_epoch: state.policy_epoch,
        lease_expires_at: state.lease_expires_at,
      }));
    if (items.length === 0) {
      throw new DomainError(
        'NO_HEALTHY_GATEWAY',
        'No independently addressed gateway currently has a valid accepting lease',
        503,
      );
    }
    return {
      generated_at: new Date(now).toISOString(),
      device_id: credential.device_id,
      items,
    };
  });

  app.get('/tunnel/gateways', {
    preHandler: deps.guard.require('tunnel:gateways:read'),
  }, async (request) => {
    requireNamedAdministrator(request.principal);
    const states = indexGatewayRuntimeStates(await deps.store.listGatewayRuntimeStates());
    return {
      items: broker.gatewayEndpoints.map((endpoint) => ({
        gateway_id: endpoint.gatewayId,
        endpoint: {
          protocol: endpoint.protocol,
          host: endpoint.host,
          port: endpoint.port,
          nat_traversal_port: endpoint.protocol === 'ikev2' ? 4500 : null,
          security_profiles: endpoint.protocol === 'ikev2'
            ? [
                'ikev2-classical-p384-aes256gcm-sha384-v1',
                'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1',
              ]
            : [],
        },
        runtime: states.byGatewayId.get(endpoint.gatewayId) ?? null,
        effective_accepting_new_sessions: gatewayRuntimeIsAccepting(
          states.duplicateGatewayIds.has(endpoint.gatewayId)
            ? null
            : states.byGatewayId.get(endpoint.gatewayId) ?? null,
          Date.now(),
          endpoint.gatewayId,
        ),
      })),
    };
  });

  app.patch<{ Params: GatewayIdParams; Body: GatewayDesiredStateBody }>('/tunnel/gateways/:gateway_id', {
    preHandler: deps.guard.require('tunnel:gateways:write'),
    schema: { params: GatewayIdParamsSchema, body: GatewayDesiredStateBodySchema },
  }, async (request) => {
    const principal = requireSessionPrincipal(request.principal);
    if (!broker.gatewayIds.includes(request.params.gateway_id)) {
      throw new DomainError('UNKNOWN_GATEWAY', 'Requested gateway is not approved', 404);
    }
    let terminatedSessions = 0;
    const auditDetails: JsonObject = {
      desired_state: request.body.desired_state,
      expected_control_version: request.body.expected_control_version,
    };
    let state: GatewayRuntimeState;
    try {
      state = await deps.audit.mutateForPrincipal(principal, {
        action: 'tunnel.gateway.desired_state.set',
        resource_type: 'tunnel_gateway',
        resource_id: request.params.gateway_id,
        result: 'success',
        source_ip: request.ip,
        request_id: request.id,
        details: auditDetails,
      }, async (transaction) => {
        const updated = await transaction.setGatewayDesiredState(
          request.params.gateway_id,
          request.body.desired_state,
          request.body.expected_control_version,
        );
        if (!updated) {
          throw new DomainError(
            'VERSION_CONFLICT',
            'Gateway control state changed concurrently; reload and retry',
            409,
          );
        }
        if (request.body.desired_state === 'disabled') {
          terminatedSessions = await transaction.terminateTunnelSessionsForGateway(
            request.params.gateway_id,
            'gateway_disabled',
          );
          auditDetails.terminated_sessions = terminatedSessions;
        }
        return updated;
      });
    } catch (error) {
      if (error instanceof DomainError && error.code === 'VERSION_CONFLICT') {
        await deps.audit.recordForPrincipal(principal, {
          action: 'tunnel.gateway.desired_state.set',
          resource_type: 'tunnel_gateway',
          resource_id: request.params.gateway_id,
          result: 'failure',
          source_ip: request.ip,
          request_id: request.id,
          details: {
            ...auditDetails,
            reason: 'version_conflict',
          },
        });
      }
      throw error;
    }
    return {
      ...state,
      effective_accepting_new_sessions: gatewayRuntimeIsAccepting(state, Date.now(), request.params.gateway_id),
      terminated_sessions: terminatedSessions,
    };
  });

  app.put<{ Params: IdParams; Body: UpsertDeviceTunnelCredentialBody }>('/devices/:id/tunnel-credential', {
    preHandler: deps.guard.require('devices:write'),
    schema: { params: IdParamsSchema, body: UpsertDeviceTunnelCredentialBodySchema },
  }, async (request) => {
    const principal = requireSessionPrincipal(request.principal);
    validateCredentialState(request.body);
    const device = await deps.store.getDevice(request.params.id);
    if (!device) throw new DomainError('NOT_FOUND', 'Device not found', 404);
    const normalizedThumbprint = normalizeCertificateThumbprintSha256(request.body.certificate_thumbprint_sha256);
    const existing = await deps.store.getDeviceTunnelCredential(device.id);
    if (existing) {
      throw new DomainError(
        'DEVICE_CERTIFICATE_LIFECYCLE_REQUIRED',
        'An enrolled tunnel credential can be renewed or revoked only through the certificate lifecycle endpoints.',
        409,
      );
    }
    if (request.body.expected_version !== undefined || request.body.status !== 'active') {
      throw new DomainError(
        'DEVICE_CERTIFICATE_INITIAL_COMMISSIONING_INVALID',
        'Initial tunnel credential commissioning requires a new active credential without expected_version.',
        409,
      );
    }
    const record = await deps.audit.mutateForPrincipal(principal, {
      action: 'device.tunnel_credential.upsert',
      resource_type: 'device',
      resource_id: device.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: { status: request.body.status, thumbprint_suffix: normalizedThumbprint.slice(-12) },
    }, async (transaction) => {
      const commissioned = await transaction.upsertDeviceTunnelCredential(device.id, {
        certificate_thumbprint_sha256: normalizedThumbprint,
        public_key_spki_sha256: request.body.public_key_spki_sha256?.toLowerCase() ?? null,
        status: 'active',
        not_before: request.body.not_before,
        not_after: request.body.not_after,
        revoked_at: null,
      });
      if (!commissioned) return null;
      const generation = await transaction.recordDeviceCertificateGeneration(device.id, {
        certificate_serial: device.certificate_serial,
        certificate_thumbprint_sha256: commissioned.certificate_thumbprint_sha256,
        public_key_spki_sha256: commissioned.public_key_spki_sha256,
        status: 'active',
        not_before: commissioned.not_before,
        not_after: commissioned.not_after,
        revoked_at: null,
      });
      if (!generation) {
        throw new DomainError(
          'DEVICE_CERTIFICATE_GENERATION_CONFLICT',
          'The certificate generation history conflicts with another serial or credential.',
          409,
        );
      }
      return commissioned;
    });
    if (!record) throw new DomainError('VERSION_CONFLICT', 'Tunnel credential changed concurrently', 409);
    return record;
  });

  app.post<{ Body: IssueTunnelAssertionBody }>('/tunnel/assertions', {
    preHandler: deps.guard.authenticate,
    schema: { body: IssueTunnelAssertionBodySchema },
    config: { rateLimit: { max: TUNNEL_RATE_LIMITS_PER_MINUTE.assertionIssue, timeWindow: '1 minute' } },
  }, async (request) => {
    const principal = requireSessionPrincipal(request.principal);
    if (!broker.gatewayIds.includes(request.body.gateway_id)) {
      throw new DomainError('UNKNOWN_GATEWAY', 'Requested gateway is not approved', 422);
    }
    const gatewayRuntime = await requireAcceptingGateway(deps.store, request.body.gateway_id);
    const thumbprint = peerThumbprint(request, broker);
    const credential = await deps.store.findDeviceTunnelCredentialByThumbprint(thumbprint);
    if (!credential) throw new DomainError('DEVICE_NOT_ENROLLED', 'Device tunnel credential is not enrolled', 403);
    requireDemoSessionDeviceBinding(principal, credential.device_id, deps.config);
    await requireRecentAcceptedDevicePosture(
      deps.store,
      credential.device_id,
      thumbprint,
      Date.now(),
      devicePostureMaxAgeSeconds,
    );
    const generation = gatewayRuntime.policy_generation;
    const protectedNetwork = broker.gatewayProtectedNetworks[request.body.gateway_id];
    const protectedDnsServer = broker.gatewayProtectedDnsServers[request.body.gateway_id];
    if (!protectedNetwork || !protectedDnsServer) {
      throw new DomainError(
        'GATEWAY_PROTECTED_DNS_UNAVAILABLE',
        'Requested gateway has no commissioned protected DNS path',
        503,
      );
    }
    const tunnelAssertionInput = {
      userId: principal.subject,
      userAuthEpoch: principal.auth_epoch,
      deviceId: credential.device_id,
      applicationId: request.body.application_id,
      certificateThumbprintSha256: thumbprint,
      tunnelInstanceId: request.body.tunnel_instance_id,
      clientNonce: request.body.client_nonce,
      gatewayId: request.body.gateway_id,
      mfaAuthTime: new Date(principal.mfa_authenticated_at),
      authenticationMethods: principal.authentication_methods,
      policyGeneration: generation,
      sourceZone: broker.sourceZone,
      protectedNetworks: [protectedNetwork.canonical],
      protectedDnsServers: [protectedDnsServer],
    };
    const issued = broker.tunnelAssertionSigning.format === 'v2'
      ? await issueTunnelAssertionV2(tunnelAssertionInput, {
        ...broker.signing,
        signedEnvelopeV2: {
          mlDsa65KeyId: broker.tunnelAssertionSigning.mlDsa65KeyId,
          mlDsa65Provider: tunnelAssertionMlDsa65Provider!,
          previousGeneration: generation > 1 ? generation - 1 : null,
        },
      })
      : await issueTunnelAssertion(tunnelAssertionInput, broker.signing);
    const record = await deps.audit.mutateForPrincipal(principal, {
      action: 'tunnel.assertion.issue',
      resource_type: 'tunnel_assertion',
      resource_id: issued.assertionId,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        device_id: credential.device_id,
        application_id: request.body.application_id,
        gateway_id: request.body.gateway_id,
        tunnel_instance_id: request.body.tunnel_instance_id,
        policy_generation: generation,
        signature_algorithm: broker.tunnelAssertionSigning.format === 'v2' ? 'SignedEnvelopeV2' : 'Ed25519',
      },
    }, async (transaction) => {
      const [identity, device, application, applicationPolicies] = await Promise.all([
        transaction.getIdentity(principal.subject),
        transaction.getDevice(credential.device_id),
        transaction.getApplication(request.body.application_id),
        transaction.listPoliciesForApplication(request.body.application_id),
      ]);
      await requireRecentAcceptedDevicePosture(
        transaction,
        credential.device_id,
        thumbprint,
        Date.now(),
        devicePostureMaxAgeSeconds,
      );
      const applicationDecision = evaluatePolicy({
        identity,
        device,
        application,
        policies: applicationPolicies,
        source_zone: broker.sourceZone,
        posture_state: device?.posture_state ?? 'unknown',
        certificate_serial: device?.certificate_serial ?? '',
        mfa: principal.authentication_methods.some((method) => (
          method === 'otp' || method === 'totp' || method === 'webauthn' || method === 'smartcard'
        )),
      });
      if (applicationDecision.decision !== 'allow') {
        throw new DomainError(
          'APPLICATION_TUNNEL_ACCESS_DENIED',
          'This user and device are not authorized for the requested application',
          403,
          { application_id: request.body.application_id, reason: applicationDecision.reason },
        );
      }
      if (
        !application
        || !hasCompletePublishedApplicationManifest(application)
        || !application.vip_address
        || !isUsableIpv4HostInCidr(application.vip_address, protectedNetwork)
      ) {
        throw new DomainError(
          'APPLICATION_OUTSIDE_GATEWAY_PROTECTED_NETWORK',
          'The requested application is not published inside this gateway protected network',
          422,
          { application_id: request.body.application_id, protected_network: protectedNetwork.canonical },
        );
      }
      await requireExternalApplicationRuntime(transaction, deps.config, application, Date.now());
      return transaction.createTunnelAssertionRecord({
        deployment_change_id: application.deployment_change_id ?? null,
        id: issued.assertionId,
        identity_id: principal.subject,
        user_auth_epoch: principal.auth_epoch,
        auth_session_id: principal.session_id,
        device_id: credential.device_id,
        application_id: request.body.application_id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: request.body.tunnel_instance_id,
        gateway_id: request.body.gateway_id,
        client_nonce_sha256: tunnelClientNonceDigest(request.body.client_nonce),
        authentication_methods: principal.authentication_methods,
        mfa_authenticated_at: principal.mfa_authenticated_at,
        policy_generation: generation,
        source_zone: broker.sourceZone,
        token_sha256: sha256Hex(issued.token),
        issued_at: issued.issuedAt,
        not_before: issued.issuedAt,
        expires_at: issued.expiresAt,
      });
    });
    if (!record) {
      throw new DomainError(
        'TUNNEL_ASSERTION_STATE_CHANGED',
        'User, device, certificate, or session state changed; authenticate again',
        409,
      );
    }
    return {
      assertion: issued.token,
      assertion_id: issued.assertionId,
      expires_at: issued.expiresAt,
      gateway_id: record.gateway_id,
      device_id: record.device_id,
      application_id: record.application_id,
      policy_generation: record.policy_generation,
      protected_networks: tunnelAssertionInput.protectedNetworks,
      protected_dns_servers: tunnelAssertionInput.protectedDnsServers,
    };
  });

  app.post<{ Body: RedeemTunnelAssertionBody }>('/tunnel/assertions/redeem', {
    preHandler: [deps.guard.require('tunnel:redeem'), requireBoundGatewayMtls],
    schema: { body: RedeemTunnelAssertionBodySchema },
    config: { rateLimit: { max: TUNNEL_RATE_LIMITS_PER_MINUTE.assertionRedeem, timeWindow: '1 minute' } },
  }, async (request) => {
    const principal = requireGatewayPrincipal(request.principal, request.body.gateway_id);
    if (!broker.gatewayIds.includes(request.body.gateway_id)) {
      throw new DomainError('UNKNOWN_GATEWAY', 'Requested gateway is not approved', 422);
    }
    await requireAcceptingGateway(deps.store, request.body.gateway_id);
    const gatewayPool = broker.gatewayPools[request.body.gateway_id];
    if (!gatewayPool || !isUsableIpv4HostInCidr(request.body.tunnel_ip, gatewayPool)) {
      throw new DomainError('TUNNEL_IP_OUTSIDE_GATEWAY_POOL', 'Tunnel IP is outside this gateway pool', 422);
    }
    const verified = await verifyTunnelAssertion(request.body.assertion, {
      publicKeyPem: broker.signing.publicKeyPem,
      keyId: broker.signing.keyId,
      acceptanceMode: broker.tunnelAssertionSigning.acceptanceMode,
      signedEnvelopeV2: broker.tunnelAssertionSigning.format === 'v2'
        ? {
          mlDsa65Provider: tunnelAssertionMlDsa65Provider!,
          acceptedMlDsa65KeyIds: broker.tunnelAssertionSigning.acceptedMlDsa65KeyIds,
        }
        : null,
    }, {
      gatewayId: request.body.gateway_id,
      deviceId: request.body.device_id,
      applicationId: request.body.application_id,
      certificateThumbprintSha256: request.body.certificate_thumbprint_sha256,
      tunnelInstanceId: request.body.tunnel_instance_id,
      clientNonce: request.body.client_nonce,
      protectedNetworks: [broker.gatewayProtectedNetworks[request.body.gateway_id]!.canonical],
      protectedDnsServers: [broker.gatewayProtectedDnsServers[request.body.gateway_id]!],
    });
    requireExactTunnelTransportEvidence(request.body.transport ?? DEFAULT_TUNNEL_TRANSPORT);
    const record = await deps.audit.mutateForPrincipal(principal, {
      action: 'tunnel.assertion.redeem',
      resource_type: 'tunnel_assertion',
      resource_id: verified.assertionId,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: {
        identity_id: verified.userId,
        device_id: verified.deviceId,
        application_id: verified.applicationId,
        gateway_id: verified.gatewayId,
        tunnel_instance_id: verified.tunnelInstanceId,
        policy_generation: verified.policyGeneration,
        signature_algorithm: request.body.assertion.startsWith('stv2.') ? 'SignedEnvelopeV2' : 'Ed25519',
        transport: request.body.transport?.protocol ?? DEFAULT_TUNNEL_TRANSPORT.protocol,
        security_profile_id: request.body.transport?.security_profile_id ?? DEFAULT_TUNNEL_TRANSPORT.security_profile_id,
      },
    }, async (transaction) => {
      const now = Date.now();
      const [identity, device, application, applicationPolicies] = await Promise.all([
        transaction.getIdentity(verified.userId),
        transaction.getDevice(verified.deviceId),
        transaction.getApplication(verified.applicationId),
        transaction.listPoliciesForApplication(verified.applicationId),
      ]);
      await requireRecentAcceptedDevicePosture(
        transaction,
        verified.deviceId,
        verified.certificateThumbprintSha256,
        now,
        devicePostureMaxAgeSeconds,
      );
      const applicationDecision = evaluatePolicy({
        identity,
        device,
        application,
        policies: applicationPolicies,
        source_zone: verified.sourceZone,
        posture_state: device?.posture_state ?? 'unknown',
        certificate_serial: device?.certificate_serial ?? '',
        mfa: verified.authenticationMethods.some((method) => (
          method === 'otp' || method === 'totp' || method === 'webauthn' || method === 'smartcard'
        )),
        now: new Date(now),
      });
      if (applicationDecision.decision !== 'allow' || applicationDecision.session_ttl_seconds === null) {
        throw new DomainError(
          'APPLICATION_TUNNEL_ACCESS_DENIED',
          'Application authorization changed before the tunnel was admitted',
          403,
          { application_id: verified.applicationId, reason: applicationDecision.reason },
        );
      }
      const protectedNetwork = broker.gatewayProtectedNetworks[request.body.gateway_id];
      if (
        !protectedNetwork
        || !application
        || !hasCompletePublishedApplicationManifest(application)
        || !application.vip_address
        || !isUsableIpv4HostInCidr(application.vip_address, protectedNetwork)
      ) {
        throw new DomainError(
          'APPLICATION_OUTSIDE_GATEWAY_PROTECTED_NETWORK',
          'Application publication no longer matches this gateway protected network',
          409,
          { application_id: verified.applicationId },
        );
      }
      await requireExternalApplicationRuntime(transaction, deps.config, application, now);
      const authorizationExpiresAt = new Date(now + Math.min(
        broker.sessionTtlSeconds,
        applicationDecision.session_ttl_seconds,
      ) * 1000);
      const leaseExpiresAt = new Date(Math.min(
        authorizationExpiresAt.getTime(),
        now + broker.heartbeatLeaseSeconds * 1000,
      ));
      const session = await transaction.redeemTunnelAssertionAndCreateSession({
        deployment_change_id: application.deployment_change_id ?? null,
        assertion_id: verified.assertionId,
        token_sha256: sha256Hex(request.body.assertion),
        gateway_id: request.body.gateway_id,
        gateway_service_token_id: principal.id,
        tunnel_instance_id: request.body.tunnel_instance_id,
        application_id: verified.applicationId,
        tunnel_ip: request.body.tunnel_ip,
        transport: request.body.transport ?? DEFAULT_TUNNEL_TRANSPORT,
        authorization_expires_at: authorizationExpiresAt.toISOString(),
        lease_expires_at: leaseExpiresAt.toISOString(),
      });
      if (!session) return null;
      // This is an installation requirement, not a client access grant. The
      // session insert advances the policy epoch in this same transaction.
      return {
        session,
        required_policy: {
          minimum_epoch: await transaction.getGatewayPolicyEpoch(),
          application_ip: application.vip_address,
          application_port: application.listener_port,
          dns_ip: broker.gatewayProtectedDnsServers[verified.gatewayId]!,
        },
      };
    });
    if (!record) {
      throw new DomainError(
        'TUNNEL_ASSERTION_REJECTED',
        'Tunnel assertion was used, expired, revoked, changed state, or the tunnel IP is already active',
        401,
      );
    }
    gatewayPolicyCache.delete(record.session.gateway_id);
    return { ...gatewaySessionResponse(record.session), required_policy: record.required_policy };
  });

  app.post<{ Params: IdParams }>('/tunnel/sessions/:id/heartbeat', {
    preHandler: [deps.guard.require('tunnel:heartbeat'), requireBoundGatewayMtls],
    schema: { params: IdParamsSchema },
    config: { rateLimit: { max: TUNNEL_RATE_LIMITS_PER_MINUTE.heartbeat, timeWindow: '1 minute' } },
  }, async (request) => {
    const principal = requireGatewayPrincipal(request.principal);
    const evaluatedAtMs = Date.now();
    const existingSession = await deps.store.getTunnelSession(request.params.id);
    if (
      existingSession
      && existingSession.status === 'active'
      && existingSession.gateway_id === principal.gateway_id
    ) {
      const initialFreshness = await sessionPostureFreshness(
        deps.store,
        existingSession,
        evaluatedAtMs,
      );
      if (!initialFreshness.fresh) {
        const auditDetails: JsonObject = {
          gateway_id: principal.gateway_id,
          device_id: existingSession.device_id,
          freshness_reason: initialFreshness.reason,
        };
        const revalidated = await deps.audit.mutateForPrincipal(principal, {
          action: 'tunnel.session.posture_revalidate',
          resource_type: 'tunnel_session',
          resource_id: existingSession.id,
          result: 'success',
          source_ip: request.ip,
          request_id: request.id,
          details: auditDetails,
        }, async (transaction) => {
          const current = await transaction.getTunnelSession(existingSession.id);
          if (
            !current
            || current.status !== 'active'
            || current.gateway_id !== principal.gateway_id
          ) return { fresh: false, freshness: initialFreshness, terminated: null };
          const freshness = await sessionPostureFreshness(transaction, current, Date.now());
          if (freshness.fresh) {
            auditDetails.outcome = 'fresh_report_observed_during_revalidation';
            return { fresh: true, freshness, terminated: null };
          }
          const terminated = await transaction.terminateTunnelSession(
            current.id,
            principal.gateway_id,
            principal.id,
            `device_posture_${freshness.reason}`,
          );
          auditDetails.outcome = terminated ? 'session_terminated' : 'session_already_inactive';
          auditDetails.freshness_reason = freshness.reason;
          return { fresh: false, freshness, terminated };
        });
        if (!revalidated.fresh) {
          if (revalidated.terminated) gatewayPolicyCache.delete(revalidated.terminated.gateway_id);
          throw postureFreshnessError(revalidated.freshness);
        }
      }
    }
    const leaseExpiresAt = new Date(evaluatedAtMs + broker.heartbeatLeaseSeconds * 1000).toISOString();
    // Heartbeats deliberately bypass the serialized administrative audit
    // chain. They update only the lease/version fields and are represented by
    // ordinary structured access/metrics logs; disconnect and revocation
    // events remain durable and audited.
    const session = await deps.store.heartbeatTunnelSession(
      request.params.id,
      principal.gateway_id,
      principal.id,
      leaseExpiresAt,
    );
    if (!session) {
      throw new DomainError('TUNNEL_SESSION_NOT_ACTIVE', 'Tunnel session is absent, expired, or revoked', 409);
    }
    return gatewaySessionResponse(session);
  });

  app.delete<{ Params: IdParams; Body: TunnelSessionGatewayTerminateBody }>('/tunnel/sessions/:id', {
    preHandler: [deps.guard.require('tunnel:terminate'), requireBoundGatewayMtls],
    schema: { params: IdParamsSchema, body: TunnelSessionGatewayTerminateBodySchema },
    config: { rateLimit: { max: TUNNEL_RATE_LIMITS_PER_MINUTE.terminate, timeWindow: '1 minute' } },
  }, async (request) => {
    const principal = requireGatewayPrincipal(request.principal);
    const session = await deps.audit.mutateForPrincipal(principal, {
      action: 'tunnel.session.terminate_by_gateway',
      resource_type: 'tunnel_session',
      resource_id: request.params.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: { gateway_id: principal.gateway_id, reason: request.body.reason },
    }, (transaction) => transaction.terminateTunnelSession(
      request.params.id,
      principal.gateway_id,
      principal.id,
      request.body.reason,
    ));
    if (!session) throw new DomainError('TUNNEL_SESSION_NOT_ACTIVE', 'Tunnel session is not active for this gateway', 409);
    gatewayPolicyCache.delete(session.gateway_id);
    return gatewaySessionResponse(session);
  });

  app.get<{ Querystring: TunnelRevocationQueryBody; Reply: TunnelRevocationPageBody }>('/tunnel/revocations', {
    preHandler: [deps.guard.require('tunnel:events'), requireBoundGatewayMtls],
    schema: {
      querystring: TunnelRevocationQuerySchema,
      response: { 200: TunnelRevocationPageSchema },
    },
    config: { rateLimit: { max: TUNNEL_RATE_LIMITS_PER_MINUTE.revocationPoll, timeWindow: '1 minute' } },
  }, async (request) => {
    const principal = requireGatewayPrincipal(request.principal);
    const query = {
      after_sequence: request.query.after_sequence ?? 0,
      page_size: request.query.page_size ?? 250,
    };
    const page = await deps.store.listTunnelRevocationEvents(principal.gateway_id, query);
    return validateTunnelRevocationPage(page, principal.gateway_id, query.after_sequence, query.page_size);
  });

  app.get('/tunnel/gateway-policy', {
    preHandler: [deps.guard.require('tunnel:policy'), requireBoundGatewayMtls],
    config: { rateLimit: { max: TUNNEL_RATE_LIMITS_PER_MINUTE.policyFetch, timeWindow: '1 minute' } },
  }, async (request, reply) => {
    const principal = requireGatewayPrincipal(request.principal);
    const ifNoneMatch = exactGatewayPolicyCondition(request.headers['if-none-match']);
    if (!broker.gatewayIds.includes(principal.gateway_id)) {
      throw new DomainError('UNKNOWN_GATEWAY', 'Service credential is bound to an unapproved gateway', 403);
    }
    const cached = ifNoneMatch === null
      ? undefined
      : gatewayPolicyCache.get(principal.gateway_id);
    if (cached && cached.etag === ifNoneMatch) {
      const snapshotExpiresAtMs = Date.parse(cached.expiresAt);
      const tokenExpiresAtMs = Date.parse(principal.service_token_expires_at);
      const locallyValid = (): boolean => {
        const currentTime = Date.now();
        return Number.isFinite(snapshotExpiresAtMs)
          && Number.isFinite(tokenExpiresAtMs)
          && currentTime < snapshotExpiresAtMs
          && currentTime < tokenExpiresAtMs
          && currentTime < cached.revalidationDeadlineMs;
      };
      if (locallyValid()) {
        let currentEpoch: number | null = null;
        try {
          // This SELECT is the shortcut's authorization linearization point.
          // A policy mutation committed after it is observed by the next
          // three-second gateway poll; an uncommitted mutation cannot leak
          // through the transactionally projected epoch.
          currentEpoch = await deps.store.getGatewayPolicyEpoch();
        } catch {
          // A failed/missing epoch can never authorize the shortcut. Continue
          // through the coherent materialization path, which will fail closed
          // if the authoritative epoch remains unavailable.
          gatewayPolicyCache.delete(principal.gateway_id);
        }
        if (currentEpoch === cached.epoch && locallyValid()) {
          setGatewayPolicyHeaders(reply, cached.etag, cached.generation, cached.expiresAt);
          return reply.code(304).send();
        }
      }
    }
    const auditDetails: JsonObject = { gateway_id: principal.gateway_id };
    const snapshot = await deps.audit.snapshotForPrincipal(principal, {
      action: 'tunnel.gateway_policy.fetch',
      resource_type: 'gateway_policy_snapshot',
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: auditDetails,
    }, async (transaction) => {
      // auditedSnapshot uses REPEATABLE READ. Material and the epoch read below
      // therefore describe one coherent committed database snapshot.
      const evaluatedAt = new Date();
      const policyState = await gatewayPolicyState(
        transaction,
        principal.gateway_id,
        broker.gatewayProtectedNetworks[principal.gateway_id]!,
        broker.gatewayProtectedDnsServers[principal.gateway_id]!,
        principal.service_token_expires_at,
        evaluatedAt,
        devicePostureMaxAgeSeconds,
        deps.config,
      );
      const tuples = policyState.tuples;
      const tupleSha256 = gatewayPolicyTupleDigest(tuples);
      const policyEpoch = await transaction.getGatewayPolicyEpoch();
      const effectiveLifetimeMs = Math.min(
        broker.firewallSnapshotTtlSeconds * 1000,
        policyState.revalidationDeadlineMs - evaluatedAt.getTime(),
      );
      const minimumReusableLifetimeMs = Math.min(
        10_000,
        Math.max(1_000, Math.floor(effectiveLifetimeMs / 3)),
      );
      const reuseThreshold = new Date(
        evaluatedAt.getTime() + minimumReusableLifetimeMs,
      );
      const reusable = await transaction.findReusableGatewayPolicySnapshot(
        principal.gateway_id,
        tupleSha256,
        reuseThreshold.toISOString(),
      );
      if (reusable && reusableGatewayPolicySnapshotIsCurrentAndAuthentic({
        snapshot: reusable,
        gatewayId: principal.gateway_id,
        tupleSha256,
        policyEpoch,
        signingKeyId: broker.firewallSigning.keyId,
        signingPublicKeyPem: broker.firewallSigning.publicKeyPem,
      }) && Date.parse(reusable.expires_at) <= policyState.revalidationDeadlineMs) {
        Object.assign(auditDetails, {
          generation: reusable.generation,
          tuple_count: reusable.tuple_count,
          expires_at: reusable.expires_at,
          reused: true,
        });
        return {
          record: reusable,
          reused: true,
          epoch: policyEpoch,
          revalidationDeadlineMs: policyState.revalidationDeadlineMs,
        };
      }
      const generation = await transaction.nextGatewayPolicyGeneration();
      const expiresAtMs = Math.min(
        evaluatedAt.getTime() + broker.firewallSnapshotTtlSeconds * 1000,
        policyState.revalidationDeadlineMs,
      );
      if (!Number.isFinite(expiresAtMs) || expiresAtMs <= evaluatedAt.getTime()) {
        throw new DomainError(
          'GATEWAY_POLICY_REVALIDATION_DEADLINE_INVALID',
          'Gateway policy authority expires before a safe signed snapshot can be issued',
          503,
        );
      }
      const expiresAt = new Date(expiresAtMs);
      const created = createGatewayPolicyEnvelope({
        gatewayId: principal.gateway_id,
        generation,
        policyEpoch,
        issuedAt: evaluatedAt.toISOString(),
        expiresAt: expiresAt.toISOString(),
        tuples,
        keyId: broker.firewallSigning.keyId,
        privateKeyPem: broker.firewallSigning.privateKeyPem,
      });
      const record = await transaction.createGatewayPolicySnapshot({
        gateway_id: principal.gateway_id,
        generation,
        tuple_sha256: tupleSha256,
        tuple_count: created.tuples.length,
        issued_at: evaluatedAt.toISOString(),
        expires_at: expiresAt.toISOString(),
        signing_key_id: broker.firewallSigning.keyId,
        envelope: created.envelope,
        created_by_service_token_id: principal.id,
      });
      Object.assign(auditDetails, {
        generation: record.generation,
        tuple_count: record.tuple_count,
        expires_at: record.expires_at,
        reused: false,
      });
      return {
        record,
        reused: false,
        epoch: policyEpoch,
        revalidationDeadlineMs: policyState.revalidationDeadlineMs,
      };
    });
    const etag = `"st-gateway-policy-${snapshot.record.generation}"`;
    rememberGatewayPolicy(principal.gateway_id, {
      etag,
      generation: snapshot.record.generation,
      expiresAt: snapshot.record.expires_at,
      epoch: snapshot.epoch,
      revalidationDeadlineMs: Math.min(
        snapshot.revalidationDeadlineMs,
        Date.parse(snapshot.record.expires_at),
      ),
    });
    setGatewayPolicyHeaders(reply, etag, snapshot.record.generation, snapshot.record.expires_at);
    if (ifNoneMatch === etag) return reply.code(304).send();
    return snapshot.record.envelope;
  });

  app.get<{ Querystring: TunnelSessionQuery }>('/tunnel/sessions', {
    preHandler: deps.guard.require('tunnel:sessions:read'),
    schema: { querystring: TunnelSessionQuerySchema },
  }, async (request) => {
    requireNamedAdministrator(request.principal);
    return deps.store.listTunnelSessions({
      page: request.query.page ?? 1,
      page_size: request.query.page_size ?? 25,
      ...(request.query.status === undefined ? {} : { status: request.query.status }),
      ...(request.query.gateway_id === undefined ? {} : { gateway_id: request.query.gateway_id }),
    });
  });

  app.post<{ Params: IdParams; Body: TunnelSessionAdminTerminateBody }>('/tunnel/sessions/:id/terminate', {
    preHandler: deps.guard.require('tunnel:sessions:terminate'),
    schema: { params: IdParamsSchema, body: TunnelSessionAdminTerminateBodySchema },
  }, async (request) => {
    const principal = requireSessionPrincipal(request.principal);
    const reason = request.body.reason ?? 'admin_terminated';
    const session = await deps.audit.mutateForPrincipal(principal, {
      action: 'tunnel.session.terminate_by_admin',
      resource_type: 'tunnel_session',
      resource_id: request.params.id,
      result: 'success',
      source_ip: request.ip,
      request_id: request.id,
      details: { reason },
    }, (transaction) => transaction.terminateTunnelSession(request.params.id, null, null, reason));
    if (!session) throw new DomainError('TUNNEL_SESSION_NOT_ACTIVE', 'Tunnel session is not active', 409);
    gatewayPolicyCache.delete(session.gateway_id);
    return gatewaySessionResponse(session);
  });
}
