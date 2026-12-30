import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { hmacSha256 } from '../audit/canonical.js';
import type { DatabasePool } from '../db.js';
import { DomainError } from '../errors.js';
import type {
  Application,
  AuditEvent,
  AuditInput,
  AuthSession,
  ChangeRequest,
  ConfigurationArtifact,
  DemoClientPackage,
  DemoDeviceActivationCode,
  DemoDeviceInstallationRelease,
  DemoGenericClientPackage,
  DemoOidcAccessToken,
  DemoOidcAuthorizationCode,
  DemoOnboardingSession,
  DemoPortalLaunchToken,
  Device,
  DeviceCertificateGeneration,
  DevicePostureFinding,
  DevicePostureReport,
  DeviceTunnelCredential,
  DeviceUninstallCredential,
  GatewayPolicySnapshotRecord,
  GatewayRuntimeState,
  Identity,
  IdentityMfa,
  IdentityWithCredential,
  IntegrationEventRecord,
  IntegrationSnapshotRecord,
  IntegrationSourceStatus,
  IntegrationWebhookSubscription,
  Page,
  PageRequest,
  Policy,
  PqcCapabilityEvidence,
  ServiceTokenRecord,
  TunnelAssertionRecord,
  TunnelRevocationEvent,
  TunnelSession,
} from '../types.js';
import type {
  AuditQuery,
  AuditVerification,
  ControlPlaneStore,
  ConsumeDeviceBootstrapAuthorizationInput,
  ConsumeDemoOidcAuthorizationCodeInput,
  CreateApplicationInput,
  CreateArtifactInput,
  CreateChangeRequestInput,
  CreateDemoDeviceInstallationReleaseInput,
  CreateDemoDeviceActivationCodeInput,
  CreateDemoOidcAccessTokenInput,
  CreateDemoOidcAuthorizationCodeInput,
  CreateDemoPortalLaunchTokenInput,
  CreateDeviceInput,
  CreateDeviceUninstallCredentialInput,
  CreateGatewayPolicySnapshotInput,
  GatewayHeartbeatInput,
  CreateIntegrationEventInput,
  CreateIntegrationWebhookSubscriptionInput,
  UpsertIntegrationSnapshotInput,
  CreateIdentityInput,
  CreatePolicyInput,
  CreatePqcCapabilityEvidenceInput,
  CreateServiceTokenInput,
  CreateSessionInput,
  CreateTunnelAssertionRecordInput,
  GatewayPolicyMaterial,
  RedeemTunnelAssertionAndCreateSessionInput,
  RedeemDemoDeviceActivationCodeInput,
  RedeemDemoClientCommissioningInput,
  ReplaceApplicationInput,
  ReplaceDeviceInput,
  ReplaceIdentityInput,
  ReplaceIntegrationWebhookSubscriptionInput,
  ReplacePolicyInput,
  RecordDevicePostureAssessmentInput,
  RecordDeviceCertificateGenerationInput,
  AcknowledgeDevicePostureFindingInput,
  RotateDeviceUninstallCredentialInput,
  ServiceTokenPrincipalRecord,
  SessionPrincipalRecord,
  TransitionChangeRequestInput,
  TunnelRevocationQuery,
  UpdateDemoOnboardingSessionInput,
  UpsertDemoClientPackageInput,
  UpsertDemoGenericClientPackageInput,
  UpsertDeviceTunnelCredentialInput,
} from './types.js';

type Row = Record<string, any>;
const AUDIT_ADVISORY_LOCK = 1_907_202_608;

function iso(value: unknown): string {
  if (value instanceof Date) return value.toISOString();
  return String(value);
}

function nullableIso(value: unknown): string | null {
  return value === null || value === undefined ? null : iso(value);
}

function identityFromRow(row: Row): Identity {
  return {
    id: row.id,
    username: row.username,
    display_name: row.display_name,
    kind: row.kind,
    status: row.status,
    groups: row.groups ?? [],
    roles: row.roles ?? [],
    attributes: row.attributes ?? {},
    version: row.version,
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

function deviceFromRow(row: Row): Device {
  return {
    id: row.id,
    external_id: row.external_id,
    hostname: row.hostname,
    serial_number: row.serial_number,
    owner_identity_id: row.owner_identity_id,
    device_group: row.device_group,
    certificate_serial: row.certificate_serial,
    certificate_status: row.certificate_status,
    certificate_not_before: iso(row.certificate_not_before),
    certificate_not_after: iso(row.certificate_not_after),
    certificate_revoked_at: nullableIso(row.certificate_revoked_at),
    posture_state: row.posture_state,
    status: row.status,
    attributes: row.attributes ?? {},
    last_seen_at: nullableIso(row.last_seen_at),
    version: row.version,
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

function inetHost(value: unknown): string {
  return String(value).replace(/\/32$/u, '');
}

function demoDeviceActivationCodeFromRow(row: Row): DemoDeviceActivationCode {
  return {
    id: row.id,
    device_id: row.device_id,
    approved_source_ip: inetHost(row.approved_source_ip),
    expires_at: iso(row.expires_at),
    redeemed_at: nullableIso(row.redeemed_at),
    client_commissioning_redeemed_at: nullableIso(row.client_commissioning_redeemed_at),
    revoked_at: nullableIso(row.revoked_at),
    created_by: row.created_by,
    created_at: iso(row.created_at),
  };
}

function demoOnboardingSessionFromRow(row: Row): DemoOnboardingSession {
  return {
    id: row.id,
    activation_code_id: row.activation_code_id,
    device_id: row.device_id,
    identity_id: row.identity_id,
    source_ip: inetHost(row.source_ip),
    state: row.state,
    expires_at: iso(row.expires_at),
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

function demoClientPackageFromRow(row: Row): DemoClientPackage {
  return {
    device_id: row.device_id,
    release_id: row.release_id ?? null,
    binding_sha256: row.binding_sha256 ?? null,
    uninstall_credential_version: row.uninstall_credential_version === null
      || row.uninstall_credential_version === undefined
      ? null
      : Number(row.uninstall_credential_version),
    filename: row.filename,
    relative_path: row.relative_path,
    sha256: row.sha256,
    size_bytes: Number(row.size_bytes),
    registered_by: row.registered_by,
    registered_at: iso(row.registered_at),
  };
}

function demoGenericClientPackageFromRow(row: Row): DemoGenericClientPackage {
  return {
    filename: row.filename,
    relative_path: row.relative_path,
    sha256: row.sha256,
    size_bytes: Number(row.size_bytes),
    registered_by: row.registered_by,
    registered_at: iso(row.registered_at),
  };
}

function deviceUninstallCredentialFromRow(row: Row): DeviceUninstallCredential {
  return {
    device_id: row.device_id,
    verifier_format: row.verifier_format,
    verifier_iterations: Number(row.verifier_iterations),
    verifier_salt_base64url: row.verifier_salt_base64url,
    verifier_base64url: row.verifier_base64url,
    version: Number(row.version),
    generated_by: row.generated_by,
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

function demoDeviceInstallationReleaseFromRow(row: Row): DemoDeviceInstallationRelease {
  return {
    id: row.id,
    device_id: row.device_id,
    binding_sha256: row.binding_sha256,
    uninstall_credential_version: Number(row.uninstall_credential_version),
    bootstrap_expires_at: iso(row.bootstrap_expires_at),
    generated_by: row.generated_by,
    created_at: iso(row.created_at),
  };
}

function demoOidcAuthorizationCodeFromRow(row: Row): DemoOidcAuthorizationCode {
  return {
    id: row.id,
    provider_session_id: row.provider_session_id,
    identity_id: row.identity_id,
    device_id: row.device_id,
    client_id: row.client_id,
    redirect_uri: row.redirect_uri,
    code_challenge: row.code_challenge,
    nonce: row.nonce,
    mfa_authenticated_at: iso(row.mfa_authenticated_at),
    expires_at: iso(row.expires_at),
    consumed_at: nullableIso(row.consumed_at),
    created_at: iso(row.created_at),
  };
}

function demoOidcAccessTokenFromRow(row: Row): DemoOidcAccessToken {
  return {
    provider_session_id: row.provider_session_id,
    client_session_id: row.client_session_id,
    identity_id: row.identity_id,
    device_id: row.device_id,
    client_id: row.client_id,
    expires_at: iso(row.expires_at),
    revoked_at: nullableIso(row.revoked_at),
    created_at: iso(row.created_at),
  };
}

function demoPortalLaunchTokenFromRow(row: Row): DemoPortalLaunchToken {
  return {
    id: row.id,
    device_id: row.device_id,
    return_uri: row.return_uri,
    expires_at: iso(row.expires_at),
    redeemed_at: nullableIso(row.redeemed_at),
    created_at: iso(row.created_at),
  };
}

function pqcCapabilityEvidenceFromRow(row: Row): PqcCapabilityEvidence {
  return {
    id: row.id,
    artifact_sha256: row.artifact_sha256,
    artifact_name: row.artifact_name,
    base_key_exchange: 'X25519',
    additional_key_exchange: 'ML-KEM-768',
    traffic_cipher: 'AES-256-GCM',
    rekey_verified: true,
    downgrade_rejection_verified: true,
    verifier_name: row.verifier_name,
    verifier_key_id: row.verifier_key_id,
    verified_at: iso(row.verified_at),
    valid_until: iso(row.valid_until),
    evidence: row.evidence ?? {},
    imported_at: iso(row.imported_at),
  };
}

function deviceTunnelCredentialFromRow(row: Row): DeviceTunnelCredential {
  return {
    device_id: row.device_id,
    certificate_thumbprint_sha256: row.certificate_thumbprint_sha256,
    public_key_spki_sha256: row.public_key_spki_sha256,
    status: row.status,
    not_before: iso(row.not_before),
    not_after: iso(row.not_after),
    revoked_at: nullableIso(row.revoked_at),
    version: Number(row.version),
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

function deviceCertificateGenerationFromRow(row: Row): DeviceCertificateGeneration {
  return {
    certificate_serial: row.certificate_serial,
    device_id: row.device_id,
    certificate_thumbprint_sha256: row.certificate_thumbprint_sha256,
    public_key_spki_sha256: row.public_key_spki_sha256,
    status: row.status,
    not_before: iso(row.not_before),
    not_after: iso(row.not_after),
    revoked_at: nullableIso(row.revoked_at),
    version: Number(row.version),
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

function devicePostureReportFromRow(row: Row): DevicePostureReport {
  return {
    id: row.id,
    device_id: row.device_id,
    generation: Number(row.generation),
    nonce_sha256: row.nonce_sha256,
    certificate_thumbprint_sha256: row.certificate_thumbprint_sha256,
    observed_at: iso(row.observed_at),
    received_at: iso(row.received_at),
    compared_to_report_id: row.compared_to_report_id,
    report_sha256: row.report_sha256,
    measurements: row.measurements ?? {},
    assessment: row.assessment,
    auto_quarantined: Boolean(row.auto_quarantined),
    correlation_id: row.correlation_id,
    created_at: iso(row.created_at),
  };
}

function devicePostureFindingFromRow(row: Row): DevicePostureFinding {
  return {
    id: row.id,
    report_id: row.report_id,
    device_id: row.device_id,
    code: row.code,
    severity: row.severity,
    disposition: row.disposition,
    field: row.field,
    previous_value: row.previous_value ?? null,
    current_value: row.current_value ?? null,
    title: row.title,
    guidance: row.guidance,
    re_enrollment_required: Boolean(row.re_enrollment_required),
    status: row.status,
    acknowledged_at: nullableIso(row.acknowledged_at),
    acknowledged_by: row.acknowledged_by,
    acknowledgement_note: row.acknowledgement_note,
    version: Number(row.version),
    created_at: iso(row.created_at),
  };
}

function tunnelAssertionFromRow(row: Row): TunnelAssertionRecord {
  return {
    deployment_change_id: row.deployment_change_id ?? null,
    id: row.id,
    identity_id: row.identity_id,
    user_auth_epoch: Number(row.user_auth_epoch),
    auth_session_id: row.auth_session_id,
    device_id: row.device_id,
    application_id: row.application_id,
    certificate_thumbprint_sha256: row.certificate_thumbprint_sha256,
    tunnel_instance_id: row.tunnel_instance_id,
    gateway_id: row.gateway_id,
    client_nonce_sha256: row.client_nonce_sha256,
    authentication_methods: row.authentication_methods ?? [],
    mfa_authenticated_at: iso(row.mfa_authenticated_at),
    policy_generation: Number(row.policy_generation),
    source_zone: row.source_zone,
    token_sha256: row.token_sha256,
    issued_at: iso(row.issued_at),
    not_before: iso(row.not_before),
    expires_at: iso(row.expires_at),
    redeemed_at: nullableIso(row.redeemed_at),
    redeemed_by_service_token_id: row.redeemed_by_service_token_id,
    created_at: iso(row.created_at),
  };
}

function tunnelTransportFromRow(row: Row): TunnelSession['transport'] | undefined {
  if (row.transport_protocol === undefined || row.transport_protocol === null) {
    return undefined;
  }
  const pqc = row.pqc_evidence ?? {
    profile: 'classical',
    additional_key_exchange: null,
    downgrade_rejected: false,
  };
  return {
    protocol: row.transport_protocol,
    ike_sa_id: row.strongswan_ike_sa_id ?? null,
    child_sa_id: row.strongswan_child_sa_id ?? null,
    ike_spi_i: row.strongswan_ike_spi_i ?? null,
    ike_spi_r: row.strongswan_ike_spi_r ?? null,
    xfrm_interface_id:
      row.xfrm_interface_id === null || row.xfrm_interface_id === undefined
        ? null
        : Number(row.xfrm_interface_id),
    xfrm_interface_name: row.xfrm_interface_name ?? null,
    negotiated_proposal: row.negotiated_proposal ?? null,
    security_profile_id: row.security_profile_id,
    pqc,
  };
}

function tunnelSessionFromRow(row: Row): TunnelSession {
  const transport = tunnelTransportFromRow(row);
  return {
    deployment_change_id: row.deployment_change_id ?? null,
    id: row.id,
    assertion_id: row.assertion_id,
    identity_id: row.identity_id,
    user_auth_epoch: Number(row.user_auth_epoch),
    auth_session_id: row.auth_session_id,
    device_id: row.device_id,
    application_id: row.application_id,
    certificate_thumbprint_sha256: row.certificate_thumbprint_sha256,
    tunnel_instance_id: row.tunnel_instance_id,
    tunnel_ip: String(row.tunnel_ip).replace(/\/32$/u, ''),
    gateway_id: row.gateway_id,
    gateway_service_token_id: row.gateway_service_token_id,
    authentication_methods: row.authentication_methods ?? [],
    mfa_authenticated_at: iso(row.mfa_authenticated_at),
    policy_generation: Number(row.policy_generation),
    source_zone: row.source_zone,
    status: row.status,
    started_at: iso(row.started_at),
    authorization_expires_at: iso(row.authorization_expires_at),
    lease_expires_at: iso(row.lease_expires_at),
    last_heartbeat_at: iso(row.last_heartbeat_at),
    ended_at: nullableIso(row.ended_at),
    termination_reason: row.termination_reason,
    ...(transport === undefined ? {} : { transport }),
    version: Number(row.version),
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

function tunnelRevocationFromRow(row: Row): TunnelRevocationEvent {
  return {
    sequence: Number(row.sequence),
    session_id: row.session_id,
    gateway_id: row.gateway_id,
    tunnel_ip: String(row.tunnel_ip).replace(/\/32$/u, ''),
    reason: row.reason,
    occurred_at: iso(row.occurred_at),
  };
}

function gatewayPolicySnapshotFromRow(row: Row): GatewayPolicySnapshotRecord {
  return {
    id: row.id,
    gateway_id: row.gateway_id,
    generation: Number(row.generation),
    tuple_sha256: row.tuple_sha256,
    tuple_count: Number(row.tuple_count),
    issued_at: iso(row.issued_at),
    expires_at: iso(row.expires_at),
    signing_key_id: row.signing_key_id,
    envelope: row.envelope,
    created_by_service_token_id: row.created_by_service_token_id,
    created_at: iso(row.created_at),
  };
}

function gatewayRuntimeStateFromRow(row: Row): GatewayRuntimeState {
  return {
    gateway_id: row.gateway_id,
    desired_state: row.desired_state,
    reported_state: row.reported_state,
    reported_accepting_new_sessions: row.reported_accepting_new_sessions,
    active_sessions: Number(row.active_sessions),
    maximum_sessions: Number(row.maximum_sessions),
    policy_generation: Number(row.policy_generation),
    policy_epoch: Number(row.policy_epoch),
    firewall_generation: Number(row.firewall_generation),
    service_token_id: row.service_token_id,
    last_heartbeat_at: nullableIso(row.last_heartbeat_at),
    lease_expires_at: nullableIso(row.lease_expires_at),
    heartbeat_sequence: Number(row.heartbeat_sequence),
    control_version: Number(row.control_version),
    updated_at: iso(row.updated_at),
  };
}

function applicationFromRow(row: Row): Application {
  return {
    approved_deployment_generation: row.approved_deployment_generation == null ? null : Number(row.approved_deployment_generation),
    deployment_high_water: Number(row.deployment_high_water ?? 0),
    deployment_change_id: row.deployment_change_id ?? null,
    id: row.id,
    name: row.name,
    fqdn: row.fqdn,
    business_owner: row.business_owner,
    technical_owner: row.technical_owner,
    criticality: row.criticality,
    status: row.status,
    vip_address: row.vip_address,
    listener_protocol: row.listener_protocol,
    listener_port: Number(row.listener_port),
    backends: row.backends ?? [],
    tls_mode: row.tls_mode,
    certificate_profile: row.certificate_profile,
    logging_profile: row.logging_profile,
    metadata: row.metadata ?? {},
    version: row.version,
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

function policyFromRow(row: Row): Policy {
  return {
    id: row.id,
    application_id: row.application_id,
    name: row.name,
    description: row.description,
    effect: row.effect,
    priority: row.priority,
    enabled: row.enabled,
    principal_mode: row.principal_mode,
    allowed_identity_ids: row.allowed_identity_ids ?? [],
    allowed_user_groups: row.allowed_user_groups ?? [],
    allowed_device_ids: row.allowed_device_ids ?? [],
    allowed_device_groups: row.allowed_device_groups ?? [],
    allowed_source_zones: row.allowed_source_zones ?? [],
    required_posture: row.required_posture,
    require_mfa: row.require_mfa,
    session_ttl_seconds: row.session_ttl_seconds,
    conditions: row.conditions ?? {},
    version: row.version,
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

const CHANGE_SELECT = `
  id, title, description, resource_type, resource_id, external_change_id, evidence_sha256, proposed_change, rollback_plan,
  status, requested_by, approved_by, approval_comment,
  lower(implementation_window) AS implementation_start,
  upper(implementation_window) AS implementation_end,
  version, created_at, updated_at
`;

function changeFromRow(row: Row): ChangeRequest {
  return {
    id: row.id,
    title: row.title,
    description: row.description,
    resource_type: row.resource_type,
    resource_id: row.resource_id,
    external_change_id: row.external_change_id,
    evidence_sha256: row.evidence_sha256,
    proposed_change: row.proposed_change ?? {},
    rollback_plan: row.rollback_plan,
    status: row.status,
    requested_by: row.requested_by,
    approved_by: row.approved_by,
    approval_comment: row.approval_comment,
    implementation_start: nullableIso(row.implementation_start),
    implementation_end: nullableIso(row.implementation_end),
    version: row.version,
    created_at: iso(row.created_at),
    updated_at: iso(row.updated_at),
  };
}

function serviceTokenFromRow(row: Row): ServiceTokenRecord {
  return {
    id: row.id,
    name: row.name,
    roles: row.roles ?? [],
    permissions: row.permissions ?? [],
    gateway_id: row.gateway_id ?? null,
    mtls_certificate_thumbprint_sha256: row.mtls_certificate_thumbprint_sha256 ?? null,
    expires_at: iso(row.expires_at),
    last_used_at: nullableIso(row.last_used_at),
    revoked_at: nullableIso(row.revoked_at),
    created_by: row.created_by,
    created_at: iso(row.created_at),
  };
}

function artifactFromRow(row: Row): ConfigurationArtifact {
  return {
    id: row.id,
    application_id: row.application_id,
    generation: Number(row.generation),
    artifact_type: row.artifact_type,
    content: row.content,
    sha256: row.sha256,
    signature: row.signature,
    signature_algorithm: row.signature_algorithm,
    signing_key_id: row.signing_key_id,
    generated_by_type: row.generated_by_type,
    generated_by: row.generated_by,
    created_at: iso(row.created_at),
  };
}

function integrationEventFromRow(row: Row): IntegrationEventRecord {
  return {
    eventId: row.event_id,
    source: row.source,
    type: row.event_type,
    schemaVersion: Number(row.schema_version),
    aggregateId: row.aggregate_id,
    aggregateVersion: Number(row.aggregate_version),
    generation: Number(row.generation),
    correlationId: row.correlation_id,
    changeId: row.change_id,
    eventAt: iso(row.event_at),
    validFrom: iso(row.valid_from),
    validUntil: nullableIso(row.valid_until),
    payloadDigestSha256: row.payload_digest_sha256,
    signature: row.signature,
    data: row.data ?? {},
    receivedAt: iso(row.received_at),
  };
}

function integrationSnapshotFromRow(row: Row): IntegrationSnapshotRecord {
  return {
    source: row.source,
    schemaVersion: Number(row.schema_version),
    sourceGeneration: Number(row.source_generation),
    observedAt: iso(row.observed_at),
    validUntil: nullableIso(row.valid_until),
    payloadDigestSha256: row.payload_digest_sha256,
    signature: row.signature,
    data: row.data ?? {},
    projectionScope: row.projection_scope ?? null,
    updatedAt: iso(row.updated_at),
  };
}

function integrationSourceStatusFromRow(row: Row): IntegrationSourceStatus {
  return {
    source: row.source,
    status: row.status ?? 'unknown',
    highWaterGeneration: Number(row.high_water_generation ?? 0),
    lastEventId: row.last_event_id ?? null,
    lastEventAt: nullableIso(row.last_event_at),
    lastSnapshotGeneration: row.last_snapshot_generation === null || row.last_snapshot_generation === undefined
      ? null
      : Number(row.last_snapshot_generation),
    lastSnapshotAt: nullableIso(row.last_snapshot_at),
    deadLetterCount: Number(row.dead_letter_count ?? 0),
    lastErrorCode: row.last_error_code ?? null,
    updatedAt: nullableIso(row.updated_at),
  };
}

function integrationWebhookSubscriptionFromRow(row: Row): IntegrationWebhookSubscription {
  return {
    id: row.id,
    source: row.source,
    url: row.url,
    eventTypes: row.event_types ?? [],
    status: row.status,
    signingKeyId: row.signing_key_id,
    mtlsIdentity: row.mtls_identity,
    version: Number(row.version),
    createdAt: iso(row.created_at),
    updatedAt: iso(row.updated_at),
  };
}

function auditFromRow(row: Row): AuditEvent {
  return {
    sequence: Number(row.sequence),
    id: row.id,
    occurred_at: iso(row.occurred_at),
    request_id: row.request_id,
    actor_type: row.actor_type,
    actor_id: row.actor_id,
    action: row.action,
    resource_type: row.resource_type,
    resource_id: row.resource_id,
    result: row.result,
    source_ip: row.source_ip,
    details: row.details ?? {},
    previous_hash: row.previous_hash,
    event_hash: row.event_hash,
  };
}

function auditMaterial(event: Omit<AuditEvent, 'sequence' | 'event_hash'>): Record<string, unknown> {
  return {
    id: event.id,
    occurred_at: event.occurred_at,
    request_id: event.request_id,
    actor_type: event.actor_type,
    actor_id: event.actor_id,
    action: event.action,
    resource_type: event.resource_type,
    resource_id: event.resource_id,
    result: event.result,
    source_ip: event.source_ip,
    details: event.details,
    previous_hash: event.previous_hash,
  };
}

export class PostgresStore implements ControlPlaneStore {
  private readonly pool: DatabasePool;

  constructor(
    private readonly rootPool: DatabasePool,
    private readonly transactionClient?: PoolClient,
  ) {
    this.pool = transactionClient
      ? new Proxy(rootPool, {
        get(target, property, receiver) {
          if (property === 'query') return transactionClient.query.bind(transactionClient);
          const value = Reflect.get(target, property, receiver);
          return typeof value === 'function' ? value.bind(target) : value;
        },
      })
      : rootPool;
  }

  private async inTransaction<T>(operation: (client: PoolClient) => Promise<T>): Promise<T> {
    if (this.transactionClient) return operation(this.transactionClient);
    const client = await this.rootPool.connect();
    try {
      await client.query('BEGIN');
      const result = await operation(client);
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  async auditedMutation<T>(input: AuditInput, hmacKey: string, operation: (transaction: ControlPlaneStore) => Promise<T>): Promise<T> {
    if (this.transactionClient) {
      const result = await operation(this);
      await this.appendAudit(input, hmacKey);
      return result;
    }
    return this.inTransaction(async (client) => {
      const transaction = new PostgresStore(this.rootPool, client);
      const result = await operation(transaction);
      await transaction.appendAudit(input, hmacKey);
      return result;
    });
  }

  async auditedSnapshot<T>(input: AuditInput, hmacKey: string, operation: (transaction: ControlPlaneStore) => Promise<T>): Promise<T> {
    if (this.transactionClient) {
      const result = await operation(this);
      await this.appendAudit(input, hmacKey);
      return result;
    }
    const client = await this.rootPool.connect();
    let transactionStarted = false;
    let sessionLockHeld = false;
    try {
      // Take the audit lock before opening the repeatable-read snapshot. This
      // preserves both a coherent authorization view and the global audit chain.
      await client.query('SELECT pg_advisory_lock($1)', [AUDIT_ADVISORY_LOCK]);
      sessionLockHeld = true;
      await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
      transactionStarted = true;
      const transaction = new PostgresStore(this.rootPool, client);
      const result = await operation(transaction);
      await transaction.appendAudit(input, hmacKey);
      await client.query('COMMIT');
      transactionStarted = false;
      return result;
    } catch (error) {
      if (transactionStarted) await client.query('ROLLBACK');
      throw error;
    } finally {
      if (sessionLockHeld) await client.query('SELECT pg_advisory_unlock($1)', [AUDIT_ADVISORY_LOCK]).catch(() => undefined);
      client.release();
    }
  }

  async ping(): Promise<boolean> {
    const result = await this.pool.query<{ ok: number }>('SELECT 1 AS ok');
    return result.rows[0]?.ok === 1;
  }

  async close(): Promise<void> {
    if (!this.transactionClient) await this.rootPool.end();
  }

  async getAppliedMigrations(): Promise<Record<string, string>> {
    const result = await this.pool.query<{ version: string; checksum: string }>('SELECT version, checksum FROM schema_migrations ORDER BY version');
    return Object.fromEntries(result.rows.map((row) => [row.version, row.checksum]));
  }

  async hasOtherActiveAdmin(identityId: string): Promise<boolean> {
    await this.pool.query('SELECT pg_advisory_xact_lock($1)', [1_907_202_609]);
    const result = await this.pool.query(
      `SELECT 1 FROM identities WHERE id<>$1 AND status='active' AND roles @> ARRAY['admin']::text[] LIMIT 1`, [identityId],
    );
    return result.rowCount === 1;
  }

  async hasAnyAdmin(): Promise<boolean> {
    await this.pool.query('SELECT pg_advisory_xact_lock($1)', [1_907_202_609]);
    const result = await this.pool.query(`SELECT 1 FROM identities WHERE roles @> ARRAY['admin']::text[] LIMIT 1`);
    return result.rowCount === 1;
  }

  private async page<T>(
    select: string,
    fromAndWhere: string,
    parameters: unknown[],
    orderBy: string,
    query: PageRequest,
    map: (row: Row) => T,
  ): Promise<Page<T>> {
    const count = await this.pool.query<{ total: string }>(`SELECT count(*)::text AS total ${fromAndWhere}`, parameters);
    const limitPosition = parameters.length + 1;
    const offsetPosition = parameters.length + 2;
    const rows = await this.pool.query(
      `SELECT ${select} ${fromAndWhere} ORDER BY ${orderBy} LIMIT $${limitPosition} OFFSET $${offsetPosition}`,
      [...parameters, query.page_size, (query.page - 1) * query.page_size],
    );
    return {
      items: rows.rows.map(map),
      total: Number(count.rows[0]?.total ?? 0),
      page: query.page,
      page_size: query.page_size,
    };
  }

  async findIdentityByUsername(username: string): Promise<IdentityWithCredential | null> {
    const result = await this.pool.query(
      `SELECT i.*, c.password_hash, c.locked_until
       FROM identities i LEFT JOIN identity_credentials c ON c.identity_id = i.id
       WHERE lower(i.username) = lower($1)`,
      [username],
    );
    const row = result.rows[0];
    return row ? {
      ...identityFromRow(row), password_hash: row.password_hash, locked_until: nullableIso(row.locked_until),
      auth_epoch: Number(row.auth_epoch),
    } : null;
  }

  async findIdentityCredentialById(id: string): Promise<IdentityWithCredential | null> {
    const result = await this.pool.query(
      `SELECT i.*, c.password_hash, c.locked_until
       FROM identities i LEFT JOIN identity_credentials c ON c.identity_id = i.id
       WHERE i.id = $1`,
      [id],
    );
    const row = result.rows[0];
    return row ? {
      ...identityFromRow(row), password_hash: row.password_hash, locked_until: nullableIso(row.locked_until),
      auth_epoch: Number(row.auth_epoch),
    } : null;
  }

  async getIdentity(id: string): Promise<Identity | null> {
    const result = await this.pool.query('SELECT * FROM identities WHERE id = $1', [id]);
    return result.rows[0] ? identityFromRow(result.rows[0]) : null;
  }

  async listIdentities(query: PageRequest): Promise<Page<Identity>> {
    const values: unknown[] = [];
    const filters: string[] = [];
    if (query.status) { values.push(query.status); filters.push(`status = $${values.length}`); }
    if (query.search) { values.push(`%${query.search}%`); filters.push(`(username ILIKE $${values.length} OR display_name ILIKE $${values.length})`); }
    return this.page('*', `FROM identities${filters.length ? ` WHERE ${filters.join(' AND ')}` : ''}`, values, 'created_at DESC, id', query, identityFromRow);
  }

  async createIdentity(input: CreateIdentityInput): Promise<Identity> {
    return this.inTransaction(async (client) => {
      const id = randomUUID();
      const result = await client.query(
        `INSERT INTO identities(id, username, display_name, kind, status, groups, roles, attributes)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
        [id, input.username, input.display_name, input.kind, input.status, input.groups, input.roles, input.attributes],
      );
      if (input.password_hash) {
        await client.query('INSERT INTO identity_credentials(identity_id, password_hash) VALUES ($1,$2)', [id, input.password_hash]);
      }
      return identityFromRow(result.rows[0]);
    });
  }

  async replaceIdentity(id: string, input: ReplaceIdentityInput): Promise<Identity | null> {
    return this.inTransaction(async (client) => {
      const result = await client.query(
        `UPDATE identities SET username=$2, display_name=$3, kind=$4, status=$5, groups=$6, roles=$7,
          attributes=$8, version=version+1, auth_epoch=auth_epoch+CASE WHEN $10 THEN 1 ELSE 0 END, updated_at=now()
         WHERE id=$1 AND version=$9 RETURNING *`,
        [id, input.username, input.display_name, input.kind, input.status, input.groups, input.roles, input.attributes,
          input.expected_version, input.invalidate_sessions],
      );
      if (!result.rows[0]) return null;
      if (input.password_hash) {
        await client.query(
          `INSERT INTO identity_credentials(identity_id,password_hash) VALUES($1,$2)
           ON CONFLICT(identity_id) DO UPDATE SET password_hash=excluded.password_hash, password_changed_at=now(), failed_attempts=0, locked_until=NULL`,
          [id, input.password_hash],
        );
      }
      return identityFromRow(result.rows[0]);
    });
  }

  async recordLoginFailure(identityId: string): Promise<void> {
    await this.pool.query(
      `UPDATE identity_credentials SET
       failed_attempts=CASE
         WHEN locked_until > now() THEN failed_attempts
         WHEN locked_until IS NOT NULL AND locked_until <= now() THEN 1
         ELSE failed_attempts+1
       END,
       locked_until=CASE
         WHEN locked_until > now() THEN locked_until
         WHEN locked_until IS NOT NULL AND locked_until <= now() THEN NULL
         WHEN failed_attempts+1 >= 5 THEN now()+interval '15 minutes'
         ELSE NULL
       END
       WHERE identity_id=$1`, [identityId],
    );
  }

  async clearLoginFailures(identityId: string): Promise<void> {
    await this.pool.query('UPDATE identity_credentials SET failed_attempts=0, locked_until=NULL WHERE identity_id=$1', [identityId]);
  }

  async getIdentityMfa(identityId: string): Promise<IdentityMfa | null> {
    const result = await this.pool.query('SELECT * FROM identity_mfa WHERE identity_id=$1', [identityId]);
    const row = result.rows[0];
    return row ? { identity_id: row.identity_id, encrypted_secret: row.encrypted_secret, confirmed_at: nullableIso(row.confirmed_at), last_used_step: row.last_used_step === null ? null : Number(row.last_used_step) } : null;
  }

  async upsertIdentityMfa(identityId: string, encryptedSecret: string): Promise<IdentityMfa> {
    const result = await this.pool.query(
      `INSERT INTO identity_mfa(identity_id,encrypted_secret) VALUES($1,$2)
       ON CONFLICT(identity_id) DO UPDATE SET encrypted_secret=excluded.encrypted_secret, confirmed_at=NULL, last_used_step=NULL, updated_at=now()
       RETURNING *`, [identityId, encryptedSecret],
    );
    const row = result.rows[0];
    return { identity_id: row.identity_id, encrypted_secret: row.encrypted_secret, confirmed_at: nullableIso(row.confirmed_at), last_used_step: null };
  }

  async confirmIdentityMfa(identityId: string, usedStep: number): Promise<boolean> {
    const result = await this.pool.query(
      `UPDATE identity_mfa SET confirmed_at=COALESCE(confirmed_at,now()), last_used_step=$2, updated_at=now()
       WHERE identity_id=$1 AND (last_used_step IS NULL OR last_used_step < $2) RETURNING identity_id`, [identityId, usedStep],
    );
    return result.rowCount === 1;
  }

  async consumeIdentityMfaStep(identityId: string, usedStep: number): Promise<boolean> {
    const result = await this.pool.query(
      `UPDATE identity_mfa SET last_used_step=$2, updated_at=now()
       WHERE identity_id=$1 AND confirmed_at IS NOT NULL AND (last_used_step IS NULL OR last_used_step < $2) RETURNING identity_id`, [identityId, usedStep],
    );
    return result.rowCount === 1;
  }

  async bumpIdentityAuthEpoch(identityId: string): Promise<number> {
    const result = await this.pool.query<{ auth_epoch: string }>(
      'UPDATE identities SET auth_epoch=auth_epoch+1,updated_at=now() WHERE id=$1 RETURNING auth_epoch::text',
      [identityId],
    );
    return Number(result.rows[0]?.auth_epoch ?? 0);
  }

  async getDevice(id: string): Promise<Device | null> {
    const result = await this.pool.query('SELECT * FROM devices WHERE id=$1', [id]);
    return result.rows[0] ? deviceFromRow(result.rows[0]) : null;
  }

  async listDevices(query: PageRequest): Promise<Page<Device>> {
    const values: unknown[] = [];
    const filters: string[] = [];
    if (query.status) { values.push(query.status); filters.push(`status=$${values.length}`); }
    if (query.search) { values.push(`%${query.search}%`); filters.push(`(hostname ILIKE $${values.length} OR external_id ILIKE $${values.length} OR certificate_serial ILIKE $${values.length})`); }
    return this.page('*', `FROM devices${filters.length ? ` WHERE ${filters.join(' AND ')}` : ''}`, values, 'created_at DESC, id', query, deviceFromRow);
  }

  async createDevice(input: CreateDeviceInput): Promise<Device> {
    const result = await this.pool.query(
      `INSERT INTO devices(id,external_id,hostname,serial_number,owner_identity_id,device_group,certificate_serial,
       certificate_status,certificate_not_before,certificate_not_after,certificate_revoked_at,posture_state,status,attributes,last_seen_at)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING *`,
      [randomUUID(), input.external_id, input.hostname, input.serial_number, input.owner_identity_id, input.device_group, input.certificate_serial,
        input.certificate_status, input.certificate_not_before, input.certificate_not_after, input.certificate_revoked_at,
        input.posture_state, input.status, input.attributes, input.last_seen_at],
    );
    return deviceFromRow(result.rows[0]);
  }

  async replaceDevice(id: string, input: ReplaceDeviceInput): Promise<Device | null> {
    const result = await this.pool.query(
      `UPDATE devices SET external_id=$2,hostname=$3,serial_number=$4,owner_identity_id=$5,device_group=$6,certificate_serial=$7,
       certificate_status=$8,certificate_not_before=$9,certificate_not_after=$10,certificate_revoked_at=$11,posture_state=$12,status=$13,
       attributes=$14,last_seen_at=$15,version=version+1,updated_at=now() WHERE id=$1 AND version=$16 RETURNING *`,
      [id, input.external_id, input.hostname, input.serial_number, input.owner_identity_id, input.device_group, input.certificate_serial,
        input.certificate_status, input.certificate_not_before, input.certificate_not_after, input.certificate_revoked_at,
        input.posture_state, input.status, input.attributes, input.last_seen_at, input.expected_version],
    );
    return result.rows[0] ? deviceFromRow(result.rows[0]) : null;
  }

  async getDeviceTunnelCredential(deviceId: string): Promise<DeviceTunnelCredential | null> {
    const result = await this.pool.query('SELECT * FROM device_tunnel_credentials WHERE device_id=$1', [deviceId]);
    return result.rows[0] ? deviceTunnelCredentialFromRow(result.rows[0]) : null;
  }

  async findDeviceTunnelCredentialByThumbprint(thumbprintSha256: string): Promise<DeviceTunnelCredential | null> {
    const result = await this.pool.query(
      'SELECT * FROM device_tunnel_credentials WHERE certificate_thumbprint_sha256=$1',
      [thumbprintSha256],
    );
    return result.rows[0] ? deviceTunnelCredentialFromRow(result.rows[0]) : null;
  }

  async upsertDeviceTunnelCredential(
    deviceId: string,
    input: UpsertDeviceTunnelCredentialInput,
  ): Promise<DeviceTunnelCredential | null> {
    const result = input.expected_version === undefined
      ? await this.pool.query(
        `INSERT INTO device_tunnel_credentials(
           device_id,certificate_thumbprint_sha256,public_key_spki_sha256,status,not_before,not_after,revoked_at
         )
         SELECT $1,$2,$3,$4,$5,$6,$7
         FROM devices WHERE id=$1
         ON CONFLICT (device_id) DO NOTHING
         RETURNING *`,
        [
          deviceId,
          input.certificate_thumbprint_sha256,
          input.public_key_spki_sha256,
          input.status,
          input.not_before,
          input.not_after,
          input.revoked_at,
        ],
      )
      : await this.pool.query(
        `UPDATE device_tunnel_credentials
         SET certificate_thumbprint_sha256=$2,public_key_spki_sha256=$3,status=$4,
             not_before=$5,not_after=$6,revoked_at=$7,version=version+1,updated_at=now()
         WHERE device_id=$1 AND version=$8
         RETURNING *`,
        [
          deviceId,
          input.certificate_thumbprint_sha256,
          input.public_key_spki_sha256,
          input.status,
          input.not_before,
          input.not_after,
          input.revoked_at,
          input.expected_version,
        ],
      );
    return result.rows[0] ? deviceTunnelCredentialFromRow(result.rows[0]) : null;
  }

  async recordDeviceCertificateGeneration(
    deviceId: string,
    input: RecordDeviceCertificateGenerationInput,
  ): Promise<DeviceCertificateGeneration | null> {
    const result = await this.pool.query(
      `INSERT INTO device_certificate_generations(
         certificate_serial,device_id,certificate_thumbprint_sha256,
         public_key_spki_sha256,status,not_before,not_after,revoked_at
       )
       SELECT $2,$1,$3,$4,$5,$6,$7,$8
       FROM devices WHERE id=$1
       ON CONFLICT (certificate_serial) DO UPDATE
       SET status=excluded.status,revoked_at=excluded.revoked_at
       WHERE device_certificate_generations.device_id=excluded.device_id
         AND device_certificate_generations.certificate_thumbprint_sha256
             IS NOT DISTINCT FROM excluded.certificate_thumbprint_sha256
         AND device_certificate_generations.public_key_spki_sha256
             IS NOT DISTINCT FROM excluded.public_key_spki_sha256
         AND device_certificate_generations.not_before=excluded.not_before
         AND device_certificate_generations.not_after=excluded.not_after
         AND device_certificate_generations.status='active'
         AND excluded.status IN ('revoked','replaced')
         AND excluded.revoked_at IS NOT NULL
       RETURNING *`,
      [
        deviceId,
        input.certificate_serial,
        input.certificate_thumbprint_sha256,
        input.public_key_spki_sha256,
        input.status,
        input.not_before,
        input.not_after,
        input.revoked_at,
      ],
    );
    return result.rows[0] ? deviceCertificateGenerationFromRow(result.rows[0]) : null;
  }

  async listRevokedDeviceCertificateGenerations(
    query: PageRequest,
  ): Promise<Page<DeviceCertificateGeneration>> {
    return this.page(
      '*',
      `FROM device_certificate_generations
       WHERE status IN ('revoked','replaced') AND revoked_at IS NOT NULL`,
      [],
      'revoked_at DESC, certificate_serial',
      query,
      deviceCertificateGenerationFromRow,
    );
  }

  async consumeDeviceBootstrapAuthorization(
    input: ConsumeDeviceBootstrapAuthorizationInput,
  ): Promise<boolean> {
    if (!this.transactionClient) {
      throw new Error('Device bootstrap authorization consumption requires an active transaction');
    }
    const result = await this.pool.query(
      `INSERT INTO device_bootstrap_authorization_redemptions(
         authorization_hash,device_id,issued_at,expires_at,consumed_at
       )
       SELECT $1,$2,$3,$4,clock_timestamp()
       FROM devices
       WHERE id=$2
         AND $3::timestamptz<=clock_timestamp()+interval '60 seconds'
         AND $4::timestamptz>clock_timestamp()
         AND $4::timestamptz>$3::timestamptz
         AND $4::timestamptz<=$3::timestamptz+interval '1 day'
       ON CONFLICT DO NOTHING
       RETURNING authorization_hash`,
      [input.authorization_hash, input.device_id, input.issued_at, input.expires_at],
    );
    return result.rowCount === 1;
  }

  async getLatestDevicePostureReport(deviceId: string): Promise<DevicePostureReport | null> {
    const result = await this.pool.query(
      `SELECT * FROM device_posture_reports
       WHERE device_id=$1
       ORDER BY generation DESC, id DESC
       LIMIT 1`,
      [deviceId],
    );
    return result.rows[0] ? devicePostureReportFromRow(result.rows[0]) : null;
  }

  async listDevicePostureReports(deviceId: string, query: PageRequest): Promise<Page<DevicePostureReport>> {
    const values: unknown[] = [deviceId];
    const filters = ['device_id=$1'];
    if (query.status) {
      values.push(query.status);
      filters.push(`assessment=$${values.length}`);
    }
    if (query.search) {
      values.push(`%${query.search}%`);
      filters.push(`(report_sha256 ILIKE $${values.length} OR correlation_id ILIKE $${values.length})`);
    }
    return this.page(
      '*',
      `FROM device_posture_reports WHERE ${filters.join(' AND ')}`,
      values,
      'generation DESC, id DESC',
      query,
      devicePostureReportFromRow,
    );
  }

  async listDevicePostureFindings(deviceId: string, query: PageRequest): Promise<Page<DevicePostureFinding>> {
    const values: unknown[] = [deviceId];
    const filters = ['device_id=$1'];
    if (query.status) {
      values.push(query.status);
      filters.push(`status=$${values.length}`);
    }
    if (query.search) {
      values.push(`%${query.search}%`);
      filters.push(`(code ILIKE $${values.length} OR title ILIKE $${values.length})`);
    }
    return this.page(
      '*',
      `FROM device_posture_findings WHERE ${filters.join(' AND ')}`,
      values,
      'created_at DESC, id DESC',
      query,
      devicePostureFindingFromRow,
    );
  }

  async getDevicePostureFinding(deviceId: string, findingId: string): Promise<DevicePostureFinding | null> {
    const result = await this.pool.query(
      'SELECT * FROM device_posture_findings WHERE device_id=$1 AND id=$2',
      [deviceId, findingId],
    );
    return result.rows[0] ? devicePostureFindingFromRow(result.rows[0]) : null;
  }

  async recordDevicePostureAssessment(input: RecordDevicePostureAssessmentInput): Promise<{
    report: DevicePostureReport;
    findings: DevicePostureFinding[];
  } | null> {
    if (!this.transactionClient) {
      throw new Error('Device posture assessment recording requires an audited transaction');
    }
    const reportResult = await this.pool.query(
      `INSERT INTO device_posture_reports(
         id,device_id,generation,nonce_sha256,certificate_thumbprint_sha256,
         observed_at,compared_to_report_id,report_sha256,measurements,assessment,
         auto_quarantined,correlation_id
       )
       SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12
       FROM devices WHERE id=$2
       ON CONFLICT DO NOTHING
       RETURNING *`,
      [
        input.report.id,
        input.report.device_id,
        input.report.generation,
        input.report.nonce_sha256,
        input.report.certificate_thumbprint_sha256,
        input.report.observed_at,
        input.report.compared_to_report_id,
        input.report.report_sha256,
        input.report.measurements,
        input.report.assessment,
        input.report.auto_quarantined,
        input.report.correlation_id,
      ],
    );
    if (!reportResult.rows[0]) return null;
    const findings: DevicePostureFinding[] = [];
    for (const finding of input.findings) {
      const result = await this.pool.query(
        `INSERT INTO device_posture_findings(
           id,report_id,device_id,code,severity,disposition,field,previous_value,
           current_value,title,guidance,re_enrollment_required
         )
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
         RETURNING *`,
        [
          finding.id,
          input.report.id,
          input.report.device_id,
          finding.code,
          finding.severity,
          finding.disposition,
          finding.field,
          finding.previous_value,
          finding.current_value,
          finding.title,
          finding.guidance,
          finding.re_enrollment_required,
        ],
      );
      findings.push(devicePostureFindingFromRow(result.rows[0]));
    }
    return {
      report: devicePostureReportFromRow(reportResult.rows[0]),
      findings,
    };
  }

  async acknowledgeDevicePostureFinding(
    deviceId: string,
    findingId: string,
    input: AcknowledgeDevicePostureFindingInput,
  ): Promise<DevicePostureFinding | null> {
    const result = await this.pool.query(
      `UPDATE device_posture_findings
       SET status='acknowledged',acknowledged_at=clock_timestamp(),acknowledged_by=$3,
           acknowledgement_note=$4,version=version+1
       WHERE device_id=$1 AND id=$2 AND status='open' AND version=$5
       RETURNING *`,
      [deviceId, findingId, input.acknowledged_by, input.acknowledgement_note, input.expected_version],
    );
    return result.rows[0] ? devicePostureFindingFromRow(result.rows[0]) : null;
  }

  async getApplication(id: string): Promise<Application | null> {
    const result = await this.pool.query('SELECT * FROM applications WHERE id=$1', [id]);
    return result.rows[0] ? applicationFromRow(result.rows[0]) : null;
  }

  async lockApplications(ids: string[]): Promise<Application[]> {
    if (!this.transactionClient) throw new Error('Application locks require an active transaction');
    const uniqueIds = [...new Set(ids)].sort();
    const result = await this.pool.query(
      'SELECT * FROM applications WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE',
      [uniqueIds],
    );
    return result.rows.map(applicationFromRow);
  }

  async findApplicationByFqdn(fqdn: string): Promise<Application | null> {
    const result = await this.pool.query('SELECT * FROM applications WHERE lower(fqdn)=lower($1)', [fqdn]);
    return result.rows[0] ? applicationFromRow(result.rows[0]) : null;
  }

  async listApplications(query: PageRequest): Promise<Page<Application>> {
    const values: unknown[] = [];
    const filters: string[] = [];
    if (query.status) { values.push(query.status); filters.push(`status=$${values.length}`); }
    if (query.search) { values.push(`%${query.search}%`); filters.push(`(name ILIKE $${values.length} OR fqdn ILIKE $${values.length} OR business_owner ILIKE $${values.length})`); }
    return this.page('*', `FROM applications${filters.length ? ` WHERE ${filters.join(' AND ')}` : ''}`, values, 'created_at DESC, id', query, applicationFromRow);
  }

  async createApplication(input: CreateApplicationInput): Promise<Application> {
    const applicationId = input.id ?? randomUUID();
    const result = await this.pool.query(
      `INSERT INTO applications(id,name,fqdn,business_owner,technical_owner,criticality,status,vip_address,listener_protocol,listener_port,backends,tls_mode,certificate_profile,logging_profile,metadata)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
       ON CONFLICT(id) DO NOTHING
       RETURNING *`,
      [applicationId, input.name, input.fqdn, input.business_owner, input.technical_owner, input.criticality, input.status, input.vip_address,
        input.listener_protocol, input.listener_port, JSON.stringify(input.backends), input.tls_mode, input.certificate_profile, input.logging_profile, input.metadata],
    );
    if (!result.rows[0]) {
      throw new DomainError('APPLICATION_ID_ALREADY_EXISTS', 'The pre-approved application integration ID is already registered', 409);
    }
    return applicationFromRow(result.rows[0]);
  }

  async replaceApplication(id: string, input: ReplaceApplicationInput): Promise<Application | null> {
    if (input.deployment_binding && !this.transactionClient) throw new Error('Deployment binding requires an audited transaction');
    const result = await this.pool.query(
      `UPDATE applications SET name=$2,fqdn=$3,business_owner=$4,technical_owner=$5,criticality=$6,status=$7,vip_address=$8,
       listener_protocol=$9,listener_port=$10,backends=$11,tls_mode=$12,certificate_profile=$13,logging_profile=$14,metadata=$15,
       approved_deployment_generation=CASE WHEN $17::uuid IS NULL THEN approved_deployment_generation ELSE $18::bigint END,
       deployment_high_water=COALESCE($18::bigint, deployment_high_water),
       deployment_change_id=COALESCE($17::uuid, deployment_change_id),
       version=version+1,updated_at=now()
       WHERE id=$1 AND version=$16 RETURNING *`,
      [id, input.name, input.fqdn, input.business_owner, input.technical_owner, input.criticality, input.status, input.vip_address,
        input.listener_protocol, input.listener_port, JSON.stringify(input.backends), input.tls_mode, input.certificate_profile,
        input.logging_profile, input.metadata, input.expected_version,
        input.deployment_binding?.change_id ?? null, input.deployment_binding?.generation ?? null],
    );
    return result.rows[0] ? applicationFromRow(result.rows[0]) : null;
  }

  async getPolicy(id: string): Promise<Policy | null> {
    const result = await this.pool.query('SELECT * FROM policies WHERE id=$1', [id]);
    return result.rows[0] ? policyFromRow(result.rows[0]) : null;
  }

  async listPolicies(query: PageRequest & { application_id?: string }): Promise<Page<Policy>> {
    const values: unknown[] = [];
    const filters: string[] = [];
    if (query.status) { values.push(query.status === 'enabled'); filters.push(`enabled=$${values.length}`); }
    if (query.application_id) { values.push(query.application_id); filters.push(`application_id=$${values.length}`); }
    if (query.search) { values.push(`%${query.search}%`); filters.push(`(name ILIKE $${values.length} OR description ILIKE $${values.length})`); }
    return this.page('*', `FROM policies${filters.length ? ` WHERE ${filters.join(' AND ')}` : ''}`, values, 'priority DESC, created_at DESC, id', query, policyFromRow);
  }

  async listPoliciesForApplication(applicationId: string): Promise<Policy[]> {
    const result = await this.pool.query('SELECT * FROM policies WHERE application_id=$1 ORDER BY priority DESC,id', [applicationId]);
    return result.rows.map(policyFromRow);
  }

  async createPolicy(input: CreatePolicyInput): Promise<Policy> {
    if (!this.transactionClient) throw new Error('Policy creation requires an active audited transaction');
    const lockedApplication = await this.pool.query('SELECT id FROM applications WHERE id=$1 FOR UPDATE', [input.application_id]);
    if (!lockedApplication.rows[0]) throw new Error('Policy application does not exist');
    const result = await this.pool.query(
      `INSERT INTO policies(id,application_id,name,description,effect,priority,enabled,principal_mode,allowed_identity_ids,allowed_user_groups,
       allowed_device_ids,allowed_device_groups,allowed_source_zones,required_posture,require_mfa,session_ttl_seconds,conditions)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING *`,
      [randomUUID(), input.application_id, input.name, input.description, input.effect, input.priority, input.enabled, input.principal_mode,
        input.allowed_identity_ids, input.allowed_user_groups, input.allowed_device_ids, input.allowed_device_groups,
        input.allowed_source_zones, input.required_posture, input.require_mfa, input.session_ttl_seconds, input.conditions],
    );
    await this.pool.query('UPDATE applications SET version=version+1,updated_at=now() WHERE id=$1', [input.application_id]);
    return policyFromRow(result.rows[0]);
  }

  async replacePolicy(id: string, input: ReplacePolicyInput): Promise<Policy | null> {
    if (!this.transactionClient) throw new Error('Policy replacement requires an active audited transaction');
    const current = await this.pool.query<{ application_id: string }>('SELECT application_id FROM policies WHERE id=$1', [id]);
    if (!current.rows[0]) return null;
    const affectedApplications = [...new Set([current.rows[0].application_id, input.application_id])].sort();
    const lockedApplications = await this.pool.query(
      'SELECT id FROM applications WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE',
      [affectedApplications],
    );
    if (lockedApplications.rowCount !== affectedApplications.length) return null;
    const result = await this.pool.query(
      `UPDATE policies SET application_id=$2,name=$3,description=$4,effect=$5,priority=$6,enabled=$7,principal_mode=$8,
       allowed_identity_ids=$9,allowed_user_groups=$10,allowed_device_ids=$11,allowed_device_groups=$12,allowed_source_zones=$13,
       required_posture=$14,require_mfa=$15,session_ttl_seconds=$16,conditions=$17,version=version+1,updated_at=now()
       WHERE id=$1 AND version=$18 RETURNING *`,
      [id, input.application_id, input.name, input.description, input.effect, input.priority, input.enabled, input.principal_mode,
        input.allowed_identity_ids, input.allowed_user_groups, input.allowed_device_ids, input.allowed_device_groups,
        input.allowed_source_zones, input.required_posture, input.require_mfa, input.session_ttl_seconds, input.conditions,
        input.expected_version],
    );
    if (!result.rows[0]) return null;
    await this.pool.query(
      'UPDATE applications SET version=version+1,updated_at=now() WHERE id=ANY($1::uuid[])',
      [affectedApplications],
    );
    return policyFromRow(result.rows[0]);
  }

  async getChangeRequest(id: string): Promise<ChangeRequest | null> {
    const result = await this.pool.query(`SELECT ${CHANGE_SELECT} FROM change_requests WHERE id=$1`, [id]);
    return result.rows[0] ? changeFromRow(result.rows[0]) : null;
  }

  async listChangeRequests(query: PageRequest): Promise<Page<ChangeRequest>> {
    const values: unknown[] = [];
    const filters: string[] = [];
    if (query.status) { values.push(query.status); filters.push(`status=$${values.length}`); }
    if (query.search) { values.push(`%${query.search}%`); filters.push(`(title ILIKE $${values.length} OR description ILIKE $${values.length})`); }
    return this.page(CHANGE_SELECT, `FROM change_requests${filters.length ? ` WHERE ${filters.join(' AND ')}` : ''}`, values, 'created_at DESC,id', query, changeFromRow);
  }

  async createChangeRequest(input: CreateChangeRequestInput): Promise<ChangeRequest> {
    const result = await this.pool.query(
      `INSERT INTO change_requests(id,title,description,resource_type,resource_id,external_change_id,evidence_sha256,proposed_change,rollback_plan,requested_by,implementation_window)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,tstzrange($11,$12,'[)'))
       RETURNING ${CHANGE_SELECT}`,
      [randomUUID(), input.title, input.description, input.resource_type, input.resource_id, input.external_change_id,
        input.evidence_sha256, input.proposed_change, input.rollback_plan, input.requested_by,
        input.implementation_start, input.implementation_end],
    );
    return changeFromRow(result.rows[0]);
  }

  async transitionChangeRequest(id: string, input: TransitionChangeRequestInput): Promise<ChangeRequest | null> {
    const result = await this.pool.query(
      `UPDATE change_requests SET status=$2,approved_by=COALESCE($3,approved_by),approval_comment=COALESCE($4,approval_comment),
       version=version+1,updated_at=now() WHERE id=$1 AND version=$5 RETURNING ${CHANGE_SELECT}`,
      [id, input.status, input.approved_by, input.approval_comment, input.expected_version],
    );
    return result.rows[0] ? changeFromRow(result.rows[0]) : null;
  }

  async hasApprovedChangeRequest(resourceType: ChangeRequest['resource_type'], resourceId: string): Promise<boolean> {
    const result = await this.pool.query(
      `SELECT 1 FROM change_requests WHERE resource_type=$1 AND resource_id=$2 AND status IN ('approved','applied')
       AND approved_by IS NOT NULL AND approved_by <> requested_by LIMIT 1`, [resourceType, resourceId],
    );
    return result.rowCount === 1;
  }

  async createSession(input: CreateSessionInput): Promise<AuthSession | null> {
    const result = await this.pool.query(
      `INSERT INTO auth_sessions(
         id,identity_id,auth_epoch,token_hash,roles,authentication_methods,authenticated_at,mfa_authenticated_at,
         admin_device_id,expires_at,created_ip,user_agent
       )
       SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12 FROM identities
       WHERE id=$2 AND auth_epoch=$3 AND status='active'
       RETURNING id,identity_id,auth_epoch,roles,authentication_methods,authenticated_at,mfa_authenticated_at,admin_device_id,expires_at,revoked_at`,
      [
        randomUUID(),
        input.identity_id,
        input.auth_epoch,
        input.token_hash,
        input.roles,
        input.authentication_methods,
        input.authenticated_at,
        input.mfa_authenticated_at,
        input.admin_device_id ?? null,
        input.expires_at,
        input.created_ip,
        input.user_agent,
      ],
    );
    const row = result.rows[0];
    return row ? {
      id: row.id, identity_id: row.identity_id, auth_epoch: Number(row.auth_epoch), roles: row.roles,
      authentication_methods: row.authentication_methods ?? [],
      authenticated_at: iso(row.authenticated_at),
      mfa_authenticated_at: nullableIso(row.mfa_authenticated_at),
      admin_device_id: row.admin_device_id ?? null,
      expires_at: iso(row.expires_at),
      revoked_at: null,
    } : null;
  }

  async findSessionByTokenHash(tokenHash: string): Promise<SessionPrincipalRecord | null> {
    const result = await this.pool.query(
      `SELECT s.id AS session_id,s.identity_id,s.auth_epoch AS session_auth_epoch,s.roles AS session_roles,
              s.authentication_methods AS session_authentication_methods,s.authenticated_at AS session_authenticated_at,
              s.mfa_authenticated_at AS session_mfa_authenticated_at,s.admin_device_id AS session_admin_device_id,
              s.expires_at,s.revoked_at,i.*
       FROM auth_sessions s JOIN identities i ON i.id=s.identity_id
       WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>now() AND i.status='active'
         AND s.auth_epoch=i.auth_epoch`, [tokenHash],
    );
    const row = result.rows[0];
    if (!row) return null;
    void this.pool.query('UPDATE auth_sessions SET last_seen_at=now() WHERE id=$1', [row.session_id]).catch(() => undefined);
    return {
      session: {
        id: row.session_id, identity_id: row.identity_id, auth_epoch: Number(row.session_auth_epoch),
        roles: row.session_roles,
        authentication_methods: row.session_authentication_methods ?? [],
        authenticated_at: iso(row.session_authenticated_at),
        mfa_authenticated_at: nullableIso(row.session_mfa_authenticated_at),
        admin_device_id: row.session_admin_device_id ?? null,
        expires_at: iso(row.expires_at),
        revoked_at: null,
      },
      identity: identityFromRow(row),
      identity_auth_epoch: Number(row.auth_epoch),
    };
  }

  async revokeSession(id: string): Promise<boolean> {
    const result = await this.pool.query('UPDATE auth_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL RETURNING id', [id]);
    return result.rowCount === 1;
  }

  async revokeAllIdentitySessions(identityId: string): Promise<number> {
    const result = await this.pool.query('UPDATE auth_sessions SET revoked_at=now() WHERE identity_id=$1 AND revoked_at IS NULL', [identityId]);
    return result.rowCount ?? 0;
  }

  async createDemoDeviceActivationCode(
    input: CreateDemoDeviceActivationCodeInput,
  ): Promise<DemoDeviceActivationCode> {
    if (!this.transactionClient) {
      return this.inTransaction(async (client) => new PostgresStore(
        this.rootPool,
        client,
      ).createDemoDeviceActivationCode(input));
    }
    await this.pool.query(
      `UPDATE demo_device_activation_codes
       SET revoked_at=now()
       WHERE device_id=$1 AND redeemed_at IS NULL AND revoked_at IS NULL`,
      [input.device_id],
    );
    const result = await this.pool.query(
      `INSERT INTO demo_device_activation_codes(
         id,device_id,token_hash,approved_source_ip,expires_at,created_by
       )
       SELECT $1,device.id,$3,$4::inet,$5,$6
       FROM devices AS device
       WHERE device.id=$2 AND device.status='active'
       RETURNING *`,
      [
        randomUUID(),
        input.device_id,
        input.token_hash,
        input.approved_source_ip,
        input.expires_at,
        input.created_by,
      ],
    );
    if (!result.rows[0]) throw new Error('Activation-code device is not active');
    return demoDeviceActivationCodeFromRow(result.rows[0]);
  }

  async getLatestDemoDeviceActivationCode(
    deviceId: string,
  ): Promise<DemoDeviceActivationCode | null> {
    const result = await this.pool.query(
      `SELECT * FROM demo_device_activation_codes
       WHERE device_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1`,
      [deviceId],
    );
    return result.rows[0] ? demoDeviceActivationCodeFromRow(result.rows[0]) : null;
  }

  async redeemDemoDeviceActivationCode(
    input: RedeemDemoDeviceActivationCodeInput,
  ): Promise<DemoOnboardingSession | null> {
    if (!this.transactionClient) {
      return this.inTransaction(async (client) => new PostgresStore(
        this.rootPool,
        client,
      ).redeemDemoDeviceActivationCode(input));
    }
    const result = await this.pool.query(
      `WITH selected AS MATERIALIZED (
         SELECT activation.id,activation.device_id
         FROM demo_device_activation_codes AS activation
         JOIN devices AS device ON device.id=activation.device_id
         WHERE activation.token_hash=$1
           AND (activation.approved_source_ip=$2::inet OR $6::boolean)
           AND activation.redeemed_at IS NULL
           AND activation.revoked_at IS NULL
           AND activation.expires_at>clock_timestamp()
           AND device.status='active'
         FOR UPDATE OF activation
       ), redeemed AS (
         UPDATE demo_device_activation_codes AS activation
         SET redeemed_at=clock_timestamp()
         FROM selected
         WHERE activation.id=selected.id
         RETURNING activation.id,activation.device_id
       )
       INSERT INTO demo_onboarding_sessions(
         id,activation_code_id,device_id,token_hash,source_ip,state,expires_at
       )
       SELECT $3,redeemed.id,redeemed.device_id,$4,$2::inet,'activated',$5
       FROM redeemed
       RETURNING *`,
      [
        input.activation_token_hash,
        input.source_ip,
        randomUUID(),
        input.onboarding_token_hash,
        input.onboarding_expires_at,
        input.trusted_nat_source === true,
      ],
    );
    return result.rows[0] ? demoOnboardingSessionFromRow(result.rows[0]) : null;
  }

  async redeemDemoClientCommissioning(
    input: RedeemDemoClientCommissioningInput,
  ): Promise<DemoOnboardingSession | null> {
    if (!this.transactionClient) {
      return this.inTransaction(async (client) => new PostgresStore(
        this.rootPool,
        client,
      ).redeemDemoClientCommissioning(input));
    }
    const result = await this.pool.query(
      `WITH claimed AS (
         UPDATE demo_device_activation_codes AS activation
         SET client_commissioning_redeemed_at=clock_timestamp()
         WHERE activation.token_hash=$1
           AND (activation.approved_source_ip=$2::inet OR $3::boolean)
           AND activation.redeemed_at IS NOT NULL
           AND activation.client_commissioning_redeemed_at IS NULL
           AND activation.revoked_at IS NULL
           AND activation.expires_at>clock_timestamp()
           AND EXISTS (
             SELECT 1
             FROM demo_onboarding_sessions AS candidate
             JOIN devices AS device ON device.id=candidate.device_id
             WHERE candidate.activation_code_id=activation.id
               AND candidate.device_id=activation.device_id
               AND candidate.identity_id IS NOT NULL
               AND candidate.source_ip=$2::inet
               AND candidate.state='authenticated'
               AND candidate.expires_at>clock_timestamp()
               AND device.status='active'
               AND device.posture_state='compliant'
           )
         RETURNING activation.id
       )
       UPDATE demo_onboarding_sessions AS onboarding
       SET state='completed',updated_at=clock_timestamp()
       FROM claimed
       WHERE onboarding.activation_code_id=claimed.id
         AND onboarding.state='authenticated'
         AND onboarding.identity_id IS NOT NULL
         AND onboarding.source_ip=$2::inet
         AND onboarding.expires_at>clock_timestamp()
       RETURNING onboarding.*`,
      [input.activation_token_hash, input.source_ip, input.trusted_nat_source === true],
    );
    return result.rows[0] ? demoOnboardingSessionFromRow(result.rows[0]) : null;
  }

  async findDemoOnboardingSessionByTokenHash(
    tokenHash: string,
  ): Promise<DemoOnboardingSession | null> {
    const result = await this.pool.query(
      `SELECT onboarding.*
       FROM demo_onboarding_sessions AS onboarding
       JOIN devices AS device ON device.id=onboarding.device_id
       WHERE onboarding.token_hash=$1
         AND onboarding.expires_at>clock_timestamp()
         AND device.status='active'`,
      [tokenHash],
    );
    return result.rows[0] ? demoOnboardingSessionFromRow(result.rows[0]) : null;
  }

  async updateDemoOnboardingSession(
    id: string,
    input: UpdateDemoOnboardingSessionInput,
  ): Promise<DemoOnboardingSession | null> {
    const result = await this.pool.query(
      `UPDATE demo_onboarding_sessions
       SET state=$3,
           identity_id=CASE WHEN $4::uuid IS NULL THEN identity_id ELSE $4::uuid END,
           updated_at=now()
       WHERE id=$1 AND state=$2 AND expires_at>clock_timestamp()
       RETURNING *`,
      [id, input.expected_state, input.state, input.identity_id ?? null],
    );
    return result.rows[0] ? demoOnboardingSessionFromRow(result.rows[0]) : null;
  }

  async upsertDemoClientPackage(
    input: UpsertDemoClientPackageInput,
  ): Promise<DemoClientPackage | null> {
    const result = await this.pool.query(
       `INSERT INTO demo_client_packages(
         device_id,release_id,binding_sha256,uninstall_credential_version,
         filename,relative_path,sha256,size_bytes,registered_by
       )
       SELECT device.id,release.id,$3,$4,$6,$7,$8,$9,$10
       FROM devices AS device
       JOIN device_uninstall_credentials AS credential
         ON credential.device_id=device.id
       JOIN demo_device_installation_releases AS release
         ON release.device_id=device.id
       WHERE device.id=$1
         AND device.version=$5
         AND device.status='active'
         AND device.posture_state='compliant'
         AND release.id=$2
         AND release.id=(
           SELECT latest.id
           FROM demo_device_installation_releases AS latest
           WHERE latest.device_id=device.id
           ORDER BY latest.uninstall_credential_version DESC,
                    latest.created_at DESC,
                    latest.id DESC
           LIMIT 1
         )
         AND release.binding_sha256=$3
         AND release.uninstall_credential_version=$4
         AND credential.version=$4
         AND release.bootstrap_expires_at>clock_timestamp()
       ON CONFLICT(device_id) DO UPDATE SET
         release_id=excluded.release_id,
         binding_sha256=excluded.binding_sha256,
         uninstall_credential_version=excluded.uninstall_credential_version,
         filename=excluded.filename,
         relative_path=excluded.relative_path,
         sha256=excluded.sha256,
         size_bytes=excluded.size_bytes,
         registered_by=excluded.registered_by,
         registered_at=now()
       RETURNING *`,
      [
        input.device_id,
        input.release_id,
        input.binding_sha256,
        input.uninstall_credential_version,
        input.expected_device_version,
        input.filename,
        input.relative_path,
        input.sha256,
        input.size_bytes,
        input.registered_by,
      ],
    );
    return result.rows[0] ? demoClientPackageFromRow(result.rows[0]) : null;
  }

  async getDemoClientPackage(deviceId: string): Promise<DemoClientPackage | null> {
    const result = await this.pool.query(
      'SELECT * FROM demo_client_packages WHERE device_id=$1',
      [deviceId],
    );
    return result.rows[0] ? demoClientPackageFromRow(result.rows[0]) : null;
  }

  async upsertDemoGenericClientPackage(
    input: UpsertDemoGenericClientPackageInput,
  ): Promise<DemoGenericClientPackage> {
    const result = await this.pool.query(
      `INSERT INTO demo_generic_client_package(
         singleton,filename,relative_path,sha256,size_bytes,registered_by
       ) VALUES(TRUE,$1,$2,$3,$4,$5)
       ON CONFLICT(singleton) DO UPDATE SET
         filename=excluded.filename,
         relative_path=excluded.relative_path,
         sha256=excluded.sha256,
         size_bytes=excluded.size_bytes,
         registered_by=excluded.registered_by,
         registered_at=now()
       RETURNING *`,
      [
        input.filename,
        input.relative_path,
        input.sha256,
        input.size_bytes,
        input.registered_by,
      ],
    );
    return demoGenericClientPackageFromRow(result.rows[0]);
  }

  async getDemoGenericClientPackage(): Promise<DemoGenericClientPackage | null> {
    const result = await this.pool.query(
      'SELECT * FROM demo_generic_client_package WHERE singleton=TRUE',
    );
    return result.rows[0] ? demoGenericClientPackageFromRow(result.rows[0]) : null;
  }

  async getDeviceUninstallCredential(
    deviceId: string,
  ): Promise<DeviceUninstallCredential | null> {
    const result = await this.pool.query(
      'SELECT * FROM device_uninstall_credentials WHERE device_id=$1',
      [deviceId],
    );
    return result.rows[0] ? deviceUninstallCredentialFromRow(result.rows[0]) : null;
  }

  async createDeviceUninstallCredential(
    input: CreateDeviceUninstallCredentialInput,
  ): Promise<DeviceUninstallCredential | null> {
    const result = await this.pool.query(
      `INSERT INTO device_uninstall_credentials(
         device_id,verifier_format,verifier_iterations,verifier_salt_base64url,
         verifier_base64url,generated_by
       )
       SELECT device.id,$2,$3,$4,$5,$6
       FROM devices AS device
       WHERE device.id=$1 AND device.status='active'
       ON CONFLICT(device_id) DO NOTHING
       RETURNING *`,
      [
        input.device_id,
        input.verifier_format,
        input.verifier_iterations,
        input.verifier_salt_base64url,
        input.verifier_base64url,
        input.generated_by,
      ],
    );
    return result.rows[0] ? deviceUninstallCredentialFromRow(result.rows[0]) : null;
  }

  async rotateDeviceUninstallCredential(
    input: RotateDeviceUninstallCredentialInput,
  ): Promise<DeviceUninstallCredential | null> {
    const result = await this.pool.query(
      `UPDATE device_uninstall_credentials
       SET verifier_format=$2,
           verifier_iterations=$3,
           verifier_salt_base64url=$4,
           verifier_base64url=$5,
           generated_by=$6,
           version=version+1,
           updated_at=clock_timestamp()
       WHERE device_id=$1 AND version=$7
       RETURNING *`,
      [
        input.device_id,
        input.verifier_format,
        input.verifier_iterations,
        input.verifier_salt_base64url,
        input.verifier_base64url,
        input.generated_by,
        input.expected_version,
      ],
    );
    return result.rows[0] ? deviceUninstallCredentialFromRow(result.rows[0]) : null;
  }

  async createDemoDeviceInstallationRelease(
    input: CreateDemoDeviceInstallationReleaseInput,
  ): Promise<DemoDeviceInstallationRelease | null> {
    const result = await this.pool.query(
      `WITH eligible_device AS MATERIALIZED (
         SELECT device.id
         FROM devices AS device
         JOIN device_uninstall_credentials AS credential
           ON credential.device_id=device.id
         WHERE device.id=$2
           AND device.version=$7
           AND device.status='active'
           AND credential.version=$4
         FOR UPDATE OF device
       )
       INSERT INTO demo_device_installation_releases(
         id,device_id,binding_sha256,uninstall_credential_version,
         bootstrap_expires_at,generated_by
       )
       SELECT $1,eligible_device.id,$3,$4,$5,$6
       FROM eligible_device
       RETURNING *`,
      [
        randomUUID(),
        input.device_id,
        input.binding_sha256,
        input.uninstall_credential_version,
        input.bootstrap_expires_at,
        input.generated_by,
        input.expected_device_version,
      ],
    );
    return result.rows[0] ? demoDeviceInstallationReleaseFromRow(result.rows[0]) : null;
  }

  async getLatestDemoDeviceInstallationRelease(
    deviceId: string,
  ): Promise<DemoDeviceInstallationRelease | null> {
    const result = await this.pool.query(
      `SELECT * FROM demo_device_installation_releases
       WHERE device_id=$1
       ORDER BY uninstall_credential_version DESC,created_at DESC,id DESC
       LIMIT 1`,
      [deviceId],
    );
    return result.rows[0] ? demoDeviceInstallationReleaseFromRow(result.rows[0]) : null;
  }

  async createDemoOidcAuthorizationCode(
    input: CreateDemoOidcAuthorizationCodeInput,
  ): Promise<DemoOidcAuthorizationCode> {
    const result = await this.pool.query(
      `INSERT INTO demo_oidc_authorization_codes(
         id,code_hash,provider_session_id,identity_id,device_id,client_id,
         redirect_uri,code_challenge,nonce,mfa_authenticated_at,expires_at
       )
       SELECT $1,$2,session.id,session.identity_id,$5,$6,$7,$8,$9,session.mfa_authenticated_at,$10
       FROM auth_sessions AS session
       JOIN identities AS identity ON identity.id=session.identity_id
       WHERE session.id=$3
         AND session.identity_id=$4
         AND session.admin_device_id=$5::text
         AND session.revoked_at IS NULL
         AND session.expires_at>clock_timestamp()
         AND session.mfa_authenticated_at IS NOT NULL
         AND session.mfa_authenticated_at=$11::timestamptz
         AND identity.status='active'
       RETURNING *`,
      [
        randomUUID(), input.code_hash, input.provider_session_id,
        input.identity_id, input.device_id, input.client_id,
        input.redirect_uri, input.code_challenge, input.nonce, input.expires_at,
        input.mfa_authenticated_at,
      ],
    );
    if (!result.rows[0]) throw new Error('OIDC provider session is not MFA-authenticated and active');
    return demoOidcAuthorizationCodeFromRow(result.rows[0]);
  }

  async consumeDemoOidcAuthorizationCode(
    input: ConsumeDemoOidcAuthorizationCodeInput,
  ): Promise<DemoOidcAuthorizationCode | null> {
    const result = await this.pool.query(
      `UPDATE demo_oidc_authorization_codes AS code
       SET consumed_at=clock_timestamp()
       FROM auth_sessions AS session,identities AS identity
       WHERE code.code_hash=$1
         AND code.client_id=$2
         AND code.redirect_uri=$3
         AND code.code_challenge=$4
         AND code.consumed_at IS NULL
         AND code.expires_at>clock_timestamp()
         AND session.id=code.provider_session_id
         AND session.identity_id=code.identity_id
         AND session.admin_device_id=code.device_id::text
         AND session.revoked_at IS NULL
         AND session.expires_at>clock_timestamp()
         AND session.mfa_authenticated_at IS NOT NULL
         AND identity.id=code.identity_id
         AND identity.status='active'
       RETURNING code.*`,
      [input.code_hash, input.client_id, input.redirect_uri, input.code_challenge],
    );
    return result.rows[0] ? demoOidcAuthorizationCodeFromRow(result.rows[0]) : null;
  }

  async createDemoOidcAccessToken(
    input: CreateDemoOidcAccessTokenInput,
  ): Promise<DemoOidcAccessToken> {
    const result = await this.pool.query(
      `INSERT INTO demo_oidc_access_tokens(
         token_hash,provider_session_id,identity_id,device_id,client_id,expires_at
       )
       SELECT $1,session.id,session.identity_id,$4,$5,$6
       FROM auth_sessions AS session
       WHERE session.id=$2 AND session.identity_id=$3
         AND session.admin_device_id=$4::text
         AND session.mfa_authenticated_at IS NOT NULL
         AND session.revoked_at IS NULL AND session.expires_at>clock_timestamp()
       RETURNING *`,
      [
        input.token_hash, input.provider_session_id, input.identity_id,
        input.device_id, input.client_id, input.expires_at,
      ],
    );
    if (!result.rows[0]) throw new Error('OIDC provider session is no longer active');
    return demoOidcAccessTokenFromRow(result.rows[0]);
  }

  async findDemoOidcAccessTokenByHash(
    tokenHash: string,
  ): Promise<DemoOidcAccessToken | null> {
    const result = await this.pool.query(
      `SELECT token.*
       FROM demo_oidc_access_tokens AS token
       JOIN identities AS identity ON identity.id=token.identity_id
       WHERE token.token_hash=$1
         AND token.revoked_at IS NULL
         AND token.expires_at>clock_timestamp()
         AND identity.status='active'`,
      [tokenHash],
    );
    return result.rows[0] ? demoOidcAccessTokenFromRow(result.rows[0]) : null;
  }

  async bindDemoOidcAccessToken(tokenHash: string, clientSessionId: string): Promise<boolean> {
    const result = await this.pool.query(
      `UPDATE demo_oidc_access_tokens AS token
       SET client_session_id=session.id
       FROM auth_sessions AS session
       WHERE token.token_hash=$1
         AND session.id=$2
         AND session.identity_id=token.identity_id
         AND session.admin_device_id=token.device_id::text
         AND token.client_session_id IS NULL
         AND token.revoked_at IS NULL
         AND token.expires_at>clock_timestamp()
         AND session.revoked_at IS NULL
         AND session.expires_at>clock_timestamp()
       RETURNING token.token_hash`,
      [tokenHash, clientSessionId],
    );
    return result.rowCount === 1;
  }

  async revokeDemoOidcAccessToken(tokenHash: string): Promise<boolean> {
    const result = await this.pool.query(
      `UPDATE demo_oidc_access_tokens
       SET revoked_at=now()
       WHERE token_hash=$1 AND revoked_at IS NULL
       RETURNING token_hash`,
      [tokenHash],
    );
    return result.rowCount === 1;
  }

  async createDemoPortalLaunchToken(
    input: CreateDemoPortalLaunchTokenInput,
  ): Promise<DemoPortalLaunchToken> {
    const result = await this.pool.query(
      `INSERT INTO demo_portal_launch_tokens(
         id,token_hash,device_id,return_uri,expires_at
       ) VALUES($1,$2,$3,$4,$5) RETURNING *`,
      [randomUUID(), input.token_hash, input.device_id, input.return_uri, input.expires_at],
    );
    return demoPortalLaunchTokenFromRow(result.rows[0]);
  }

  async consumeDemoPortalLaunchToken(
    tokenHash: string,
    portalSessionTokenHash: string,
  ): Promise<DemoPortalLaunchToken | null> {
    const result = await this.pool.query(
      `UPDATE demo_portal_launch_tokens
       SET redeemed_at=clock_timestamp(),token_hash=$2
       WHERE token_hash=$1 AND redeemed_at IS NULL AND expires_at>clock_timestamp()
       RETURNING *`,
      [tokenHash, portalSessionTokenHash],
    );
    return result.rows[0] ? demoPortalLaunchTokenFromRow(result.rows[0]) : null;
  }

  async findDemoPortalLaunchTokenByHash(tokenHash: string): Promise<DemoPortalLaunchToken | null> {
    const result = await this.pool.query(
      `SELECT * FROM demo_portal_launch_tokens
       WHERE token_hash=$1 AND redeemed_at IS NOT NULL AND expires_at>clock_timestamp()`,
      [tokenHash],
    );
    return result.rows[0] ? demoPortalLaunchTokenFromRow(result.rows[0]) : null;
  }

  async createPqcCapabilityEvidence(
    input: CreatePqcCapabilityEvidenceInput,
  ): Promise<PqcCapabilityEvidence> {
    const result = await this.pool.query(
      `INSERT INTO pqc_capability_evidence(
         id,artifact_sha256,artifact_name,base_key_exchange,
         additional_key_exchange,traffic_cipher,rekey_verified,
         downgrade_rejection_verified,verifier_name,verifier_key_id,
         verified_at,valid_until,evidence
       ) VALUES(
         $1,$2,$3,'X25519','ML-KEM-768','AES-256-GCM',true,true,
         $4,$5,$6,$7,$8
       ) RETURNING *`,
      [
        randomUUID(), input.artifact_sha256, input.artifact_name,
        input.verifier_name, input.verifier_key_id, input.verified_at,
        input.valid_until, input.evidence,
      ],
    );
    return pqcCapabilityEvidenceFromRow(result.rows[0]);
  }

  async getLatestPqcCapabilityEvidence(): Promise<PqcCapabilityEvidence | null> {
    const result = await this.pool.query(
      `SELECT * FROM pqc_capability_evidence
       ORDER BY verified_at DESC,id DESC LIMIT 1`,
    );
    return result.rows[0] ? pqcCapabilityEvidenceFromRow(result.rows[0]) : null;
  }

  async getLatestArtifactGeneration(): Promise<number | null> {
    const result = await this.pool.query<{ generation: string | null }>(
      'SELECT max(generation)::text AS generation FROM configuration_artifacts',
    );
    const value = result.rows[0]?.generation;
    return value === null || value === undefined ? null : Number(value);
  }

  async createTunnelAssertionRecord(input: CreateTunnelAssertionRecordInput): Promise<TunnelAssertionRecord | null> {
    const result = await this.pool.query(
      `INSERT INTO tunnel_assertions(
         id,identity_id,user_auth_epoch,auth_session_id,device_id,certificate_thumbprint_sha256,
         tunnel_instance_id,gateway_id,client_nonce_sha256,authentication_methods,mfa_authenticated_at,
         policy_generation,source_zone,token_sha256,issued_at,not_before,expires_at,application_id,deployment_change_id
       )
       SELECT
         $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,application.deployment_change_id
       FROM identities AS identity
       JOIN auth_sessions AS session ON session.id=$4 AND session.identity_id=identity.id
       JOIN devices AS device ON device.id=$5
       JOIN device_tunnel_credentials AS credential ON credential.device_id=device.id
       JOIN applications AS application ON application.id=$18
         AND application.deployment_change_id IS NOT DISTINCT FROM $19::uuid
       JOIN gateway_runtime_states AS gateway_runtime ON gateway_runtime.gateway_id=$8
       JOIN service_tokens AS runtime_token ON runtime_token.id=gateway_runtime.service_token_id
       WHERE identity.id=$2
         AND identity.status='active'
         AND identity.auth_epoch=$3
         AND session.auth_epoch=identity.auth_epoch
         AND session.revoked_at IS NULL
         AND session.expires_at>now()
         AND session.mfa_authenticated_at IS NOT NULL
         AND session.authentication_methods=$10
         AND session.mfa_authenticated_at=$11
         AND device.status='active'
         AND device.posture_state='compliant'
         AND device.certificate_status='valid'
         AND device.certificate_revoked_at IS NULL
         AND device.certificate_not_before<=now()
         AND device.certificate_not_after>now()
         AND credential.status='active'
         AND credential.revoked_at IS NULL
         AND credential.not_before<=now()
         AND credential.not_after>now()
         AND credential.certificate_thumbprint_sha256=$6
         AND application.status='published'
         AND runtime_token.gateway_id=gateway_runtime.gateway_id
         AND runtime_token.revoked_at IS NULL
         AND runtime_token.expires_at>now()
         AND gateway_runtime.desired_state='active'
         AND gateway_runtime.reported_state='ready'
         AND gateway_runtime.reported_accepting_new_sessions=true
         AND gateway_runtime.active_sessions<gateway_runtime.maximum_sessions
         AND (
           SELECT count(*) FROM tunnel_sessions AS active_gateway_session
           WHERE active_gateway_session.gateway_id=$8
             AND active_gateway_session.status='active'
         ) < gateway_runtime.maximum_sessions
          AND gateway_runtime.policy_generation>0
          AND gateway_runtime.policy_epoch>0
         AND gateway_runtime.firewall_generation=gateway_runtime.policy_generation
         AND gateway_runtime.policy_generation=$12
         AND gateway_runtime.last_heartbeat_at IS NOT NULL
         AND gateway_runtime.last_heartbeat_at<=now()
         AND gateway_runtime.lease_expires_at>gateway_runtime.last_heartbeat_at
          AND gateway_runtime.lease_expires_at>now()
        RETURNING *`,
      [
        input.id,
        input.identity_id,
        input.user_auth_epoch,
        input.auth_session_id,
        input.device_id,
        input.certificate_thumbprint_sha256,
        input.tunnel_instance_id,
        input.gateway_id,
        input.client_nonce_sha256,
        input.authentication_methods,
        input.mfa_authenticated_at,
        input.policy_generation,
        input.source_zone,
        input.token_sha256,
        input.issued_at,
        input.not_before,
        input.expires_at,
        input.application_id,
        input.deployment_change_id ?? null,
      ],
    );
    return result.rows[0] ? tunnelAssertionFromRow(result.rows[0]) : null;
  }

  async redeemTunnelAssertionAndCreateSession(
    input: RedeemTunnelAssertionAndCreateSessionInput,
  ): Promise<TunnelSession | null> {
    if (!this.transactionClient) {
      throw new Error('Tunnel assertion redemption requires an active audited transaction');
    }
    // Acquire capacity before opening the redemption statement's READ COMMITTED
    // snapshot. Keeping this lock inside the CTE would let concurrent statements
    // retain snapshots taken before they waited, allowing the configured ceiling
    // to be exceeded.
    await this.pool.query(
      `SELECT
         pg_advisory_xact_lock(hashtextextended('gateway-capacity:' || $1::text, 0)),
         pg_advisory_xact_lock(hashtextextended('tunnel-ip:' || host($2::inet), 0)),
         pg_advisory_xact_lock(hashtextextended('tunnel-instance:' || $3::uuid::text, 0))`,
      [input.gateway_id, input.tunnel_ip, input.tunnel_instance_id],
    );
    // Lock every mutable authorization authority before touching session rows.
    // If a concurrent revocation wins first, READ COMMITTED rechecks the
    // updated row and this query returns no candidate. If redemption wins
    // first, the revocation waits and its termination trigger subsequently
    // sees the committed session. FOR SHARE still allows independent
    // redemptions for the same identity/device to proceed concurrently.
    const authorization = await this.pool.query(
      `WITH observed AS MATERIALIZED (
         SELECT clock_timestamp() AS admission_at
       )
       SELECT assertion.id
       FROM tunnel_assertions AS assertion
       JOIN identities AS identity ON identity.id=assertion.identity_id
       JOIN auth_sessions AS auth_session ON auth_session.id=assertion.auth_session_id
       JOIN devices AS device ON device.id=assertion.device_id
       JOIN device_tunnel_credentials AS credential ON credential.device_id=device.id
       JOIN applications AS application ON application.id=assertion.application_id
       CROSS JOIN observed
       WHERE assertion.id=$1
         AND assertion.token_sha256=$2
         AND assertion.gateway_id=$3
         AND assertion.tunnel_instance_id=$4::uuid
         AND assertion.application_id=$5::uuid
         AND assertion.deployment_change_id IS NOT DISTINCT FROM application.deployment_change_id
         AND assertion.deployment_change_id IS NOT DISTINCT FROM $6::uuid
         AND assertion.redeemed_at IS NULL
         AND assertion.not_before<=observed.admission_at
         AND assertion.expires_at>observed.admission_at
         AND identity.status='active'
         AND identity.auth_epoch=assertion.user_auth_epoch
         AND auth_session.identity_id=identity.id
         AND auth_session.auth_epoch=identity.auth_epoch
         AND auth_session.revoked_at IS NULL
         AND auth_session.expires_at>observed.admission_at
         AND device.status='active'
         AND device.posture_state='compliant'
         AND device.certificate_status='valid'
         AND device.certificate_revoked_at IS NULL
         AND device.certificate_not_before<=observed.admission_at
         AND device.certificate_not_after>observed.admission_at
         AND credential.status='active'
         AND credential.revoked_at IS NULL
         AND credential.not_before<=observed.admission_at
         AND credential.not_after>observed.admission_at
         AND credential.certificate_thumbprint_sha256=assertion.certificate_thumbprint_sha256
         AND application.status='published'
       FOR UPDATE OF assertion
       FOR SHARE OF identity,auth_session,device,credential,application`,
      [
        input.assertion_id,
        input.token_sha256,
        input.gateway_id,
        input.tunnel_instance_id,
        input.application_id,
        input.deployment_change_id ?? null,
      ],
    );
    if (!authorization.rows[0]) return null;
    // Expire only this gateway after taking its admission/control lock. A
    // global expiry before the lock can hold tunnel-session row locks while a
    // concurrent disable/revoke holds the gateway lock and waits for those
    // rows, creating an inverted lock order.
    await this.pool.query(
      `WITH observed AS MATERIALIZED (
         SELECT clock_timestamp() AS expired_at
       ), expired AS (
         UPDATE tunnel_sessions
         SET status='expired',
             ended_at=observed.expired_at,
             termination_reason=CASE
               WHEN authorization_expires_at<=observed.expired_at THEN 'authorization_expired'
               ELSE 'gateway_heartbeat_expired'
             END,
             version=version+1,
             updated_at=observed.expired_at
         FROM observed
         WHERE gateway_id=$1
           AND status='active'
           AND (
             authorization_expires_at<=observed.expired_at
             OR lease_expires_at<=observed.expired_at
           )
         RETURNING id,gateway_id,tunnel_ip,termination_reason
       ), events AS (
         INSERT INTO tunnel_revocation_events(session_id,gateway_id,tunnel_ip,reason)
         SELECT id,gateway_id,tunnel_ip,termination_reason FROM expired
         ON CONFLICT(session_id) DO NOTHING
       )
       SELECT count(*)::integer AS expired_count FROM expired`,
      [input.gateway_id],
    );
    const result = await this.pool.query(
      `WITH observed AS MATERIALIZED (
         SELECT clock_timestamp() AS admission_at
       ), candidate AS (
         SELECT assertion.*
         FROM tunnel_assertions AS assertion
         JOIN identities AS identity ON identity.id=assertion.identity_id
         JOIN auth_sessions AS auth_session ON auth_session.id=assertion.auth_session_id
         JOIN devices AS device ON device.id=assertion.device_id
         JOIN device_tunnel_credentials AS credential ON credential.device_id=device.id
         JOIN applications AS application ON application.id=assertion.application_id
         JOIN service_tokens AS gateway_token ON gateway_token.id=$4
         JOIN gateway_runtime_states AS gateway_runtime ON gateway_runtime.gateway_id=assertion.gateway_id
         CROSS JOIN observed
         WHERE assertion.id=$1
           AND assertion.token_sha256=$2
           AND assertion.gateway_id=$3
           AND assertion.application_id=$20::uuid
           AND assertion.deployment_change_id IS NOT DISTINCT FROM application.deployment_change_id
           AND assertion.redeemed_at IS NULL
           AND assertion.not_before<=observed.admission_at
           AND assertion.expires_at>observed.admission_at
           AND identity.status='active'
           AND identity.auth_epoch=assertion.user_auth_epoch
           AND auth_session.identity_id=identity.id
           AND auth_session.auth_epoch=identity.auth_epoch
           AND auth_session.revoked_at IS NULL
           AND auth_session.expires_at>observed.admission_at
           AND device.status='active'
           AND device.posture_state='compliant'
           AND device.certificate_status='valid'
           AND device.certificate_revoked_at IS NULL
           AND device.certificate_not_before<=observed.admission_at
           AND device.certificate_not_after>observed.admission_at
           AND credential.status='active'
           AND credential.revoked_at IS NULL
           AND credential.not_before<=observed.admission_at
           AND credential.not_after>observed.admission_at
           AND credential.certificate_thumbprint_sha256=assertion.certificate_thumbprint_sha256
           AND application.status='published'
           AND gateway_token.gateway_id=assertion.gateway_id
           AND gateway_token.revoked_at IS NULL
           AND gateway_token.expires_at>observed.admission_at
           AND gateway_runtime.desired_state='active'
           AND gateway_runtime.reported_state='ready'
           AND gateway_runtime.reported_accepting_new_sessions=true
           AND gateway_runtime.active_sessions<gateway_runtime.maximum_sessions
           AND (
             SELECT count(*) FROM tunnel_sessions AS active_gateway_session
             WHERE active_gateway_session.gateway_id=assertion.gateway_id
               AND active_gateway_session.status='active'
           ) < gateway_runtime.maximum_sessions
            AND gateway_runtime.policy_generation>0
            AND gateway_runtime.policy_epoch>0
           AND gateway_runtime.firewall_generation=gateway_runtime.policy_generation
           AND gateway_runtime.policy_generation=assertion.policy_generation
            AND gateway_runtime.service_token_id=$4
            AND gateway_runtime.last_heartbeat_at IS NOT NULL
            AND gateway_runtime.last_heartbeat_at<=observed.admission_at
            AND gateway_runtime.lease_expires_at>gateway_runtime.last_heartbeat_at
            AND gateway_runtime.lease_expires_at>observed.admission_at
            AND assertion.tunnel_instance_id=$9::uuid
           AND $6::timestamptz>observed.admission_at
           AND $7::timestamptz>observed.admission_at
           AND NOT EXISTS (
             SELECT 1 FROM tunnel_sessions AS active
             WHERE active.status='active'
               AND (active.tunnel_ip=$5::inet OR active.tunnel_instance_id=$9::uuid)
           )
         FOR UPDATE OF assertion
       ), redeemed AS (
         UPDATE tunnel_assertions AS assertion
         SET redeemed_at=observed.admission_at,redeemed_by_service_token_id=$4
         FROM candidate,observed
         WHERE assertion.id=candidate.id
         RETURNING assertion.*
       )
       INSERT INTO tunnel_sessions(
         id,assertion_id,identity_id,user_auth_epoch,auth_session_id,device_id,
         certificate_thumbprint_sha256,tunnel_instance_id,tunnel_ip,gateway_id,
         gateway_service_token_id,application_id,authentication_methods,mfa_authenticated_at,
         policy_generation,source_zone,started_at,authorization_expires_at,
         lease_expires_at,last_heartbeat_at,transport_protocol,
         strongswan_ike_sa_id,strongswan_child_sa_id,strongswan_ike_spi_i,
         strongswan_ike_spi_r,xfrm_interface_id,xfrm_interface_name,
         negotiated_proposal,security_profile_id,pqc_evidence,deployment_change_id
       )
       SELECT
         $8,redeemed.id,redeemed.identity_id,redeemed.user_auth_epoch,redeemed.auth_session_id,
         redeemed.device_id,redeemed.certificate_thumbprint_sha256,redeemed.tunnel_instance_id,
         $5::inet,redeemed.gateway_id,$4,redeemed.application_id,redeemed.authentication_methods,
         redeemed.mfa_authenticated_at,redeemed.policy_generation,redeemed.source_zone,
         observed.admission_at,
         LEAST($6::timestamptz,auth_session.expires_at),
         LEAST($7::timestamptz,$6::timestamptz,auth_session.expires_at),
         observed.admission_at,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19::jsonb,redeemed.deployment_change_id
       FROM redeemed
       JOIN auth_sessions AS auth_session ON auth_session.id=redeemed.auth_session_id
       CROSS JOIN observed
       RETURNING *`,
      [
        input.assertion_id,
        input.token_sha256,
        input.gateway_id,
        input.gateway_service_token_id,
        input.tunnel_ip,
        input.authorization_expires_at,
        input.lease_expires_at,
        randomUUID(),
        input.tunnel_instance_id,
        input.transport?.protocol ?? 'strongswan-ikev2',
        input.transport?.ike_sa_id ?? null,
        input.transport?.child_sa_id ?? null,
        input.transport?.ike_spi_i ?? null,
        input.transport?.ike_spi_r ?? null,
        input.transport?.xfrm_interface_id ?? null,
        input.transport?.xfrm_interface_name ?? null,
        input.transport?.negotiated_proposal ?? null,
        input.transport?.security_profile_id ?? 'ikev2-classical-p384-aes256gcm-sha384-v1',
        JSON.stringify(input.transport?.pqc ?? {
          profile: 'classical',
          additional_key_exchange: null,
          downgrade_rejected: false,
        }),
        input.application_id,
      ],
    );
    return result.rows[0] ? tunnelSessionFromRow(result.rows[0]) : null;
  }

  async getTunnelSession(id: string): Promise<TunnelSession | null> {
    await this.pool.query('SELECT expire_stale_tunnel_sessions()');
    const result = await this.pool.query('SELECT * FROM tunnel_sessions WHERE id=$1', [id]);
    return result.rows[0] ? tunnelSessionFromRow(result.rows[0]) : null;
  }

  async listTunnelSessions(query: PageRequest & { gateway_id?: string }): Promise<Page<TunnelSession>> {
    await this.pool.query('SELECT expire_stale_tunnel_sessions()');
    const values: unknown[] = [];
    const filters: string[] = [];
    if (query.status) {
      values.push(query.status);
      filters.push(`status=$${values.length}`);
    }
    if (query.gateway_id) {
      values.push(query.gateway_id);
      filters.push(`gateway_id=$${values.length}`);
    }
    return this.page(
      '*',
      `FROM tunnel_sessions${filters.length ? ` WHERE ${filters.join(' AND ')}` : ''}`,
      values,
      'started_at DESC,id',
      query,
      tunnelSessionFromRow,
    );
  }

  async heartbeatTunnelSession(
    id: string,
    gatewayId: string,
    gatewayServiceTokenId: string,
    leaseExpiresAt: string,
  ): Promise<TunnelSession | null> {
    if (!this.transactionClient) {
      return this.inTransaction(async (client) => new PostgresStore(
        this.rootPool,
        client,
      ).heartbeatTunnelSession(id, gatewayId, gatewayServiceTokenId, leaseExpiresAt));
    }
    // Lock only the session being renewed before taking a wall-clock
    // observation. A global stale-session sweep here could lock unrelated
    // sessions in the opposite order from an authorization revocation trigger
    // and deadlock the two transactions.
    await this.pool.query(
      `SELECT id
       FROM tunnel_sessions
       WHERE id=$1
         AND gateway_id=$2
         AND gateway_service_token_id=$3
       FOR UPDATE`,
      [id, gatewayId, gatewayServiceTokenId],
    );
    await this.pool.query(
      `WITH observed AS MATERIALIZED (
         SELECT clock_timestamp() AS observed_at
       ), expired AS (
         UPDATE tunnel_sessions AS tunnel
         SET status='expired',
             ended_at=observed.observed_at,
             termination_reason=CASE
               WHEN tunnel.authorization_expires_at<=observed.observed_at
                 THEN 'authorization_expired'
               ELSE 'gateway_heartbeat_expired'
             END,
             version=tunnel.version+1,
             updated_at=observed.observed_at
         FROM observed
         WHERE tunnel.id=$1
           AND tunnel.gateway_id=$2
           AND tunnel.gateway_service_token_id=$3
           AND tunnel.status='active'
           AND (
             tunnel.authorization_expires_at<=observed.observed_at
             OR tunnel.lease_expires_at<=observed.observed_at
           )
         RETURNING tunnel.id,tunnel.gateway_id,tunnel.tunnel_ip,tunnel.termination_reason
       ), event AS (
         INSERT INTO tunnel_revocation_events(session_id,gateway_id,tunnel_ip,reason)
         SELECT id,gateway_id,tunnel_ip,termination_reason FROM expired
         ON CONFLICT (session_id) DO NOTHING
       )
       SELECT count(*)::integer AS expired_count FROM expired`,
      [id, gatewayId, gatewayServiceTokenId],
    );
    const result = await this.pool.query(
      `WITH observed AS MATERIALIZED (
         SELECT clock_timestamp() AS observed_at
       )
       UPDATE tunnel_sessions AS tunnel
       SET lease_expires_at=LEAST($4::timestamptz,tunnel.authorization_expires_at),
           last_heartbeat_at=observed.observed_at,
           version=tunnel.version+1,
           updated_at=observed.observed_at
        FROM identities AS identity,devices AS device,device_tunnel_credentials AS credential,
             service_tokens AS gateway_token,gateway_runtime_states AS gateway_runtime,observed
       WHERE tunnel.id=$1
         AND tunnel.gateway_id=$2
         AND tunnel.gateway_service_token_id=$3
         AND tunnel.status='active'
         AND tunnel.authorization_expires_at>observed.observed_at
         AND identity.id=tunnel.identity_id
         AND identity.status='active'
         AND identity.auth_epoch=tunnel.user_auth_epoch
         AND device.id=tunnel.device_id
         AND device.status='active'
         AND device.posture_state='compliant'
         AND device.certificate_status='valid'
         AND device.certificate_revoked_at IS NULL
         AND device.certificate_not_before<=observed.observed_at
         AND device.certificate_not_after>observed.observed_at
         AND credential.device_id=device.id
         AND credential.status='active'
         AND credential.revoked_at IS NULL
         AND credential.not_before<=observed.observed_at
         AND credential.not_after>observed.observed_at
         AND credential.certificate_thumbprint_sha256=tunnel.certificate_thumbprint_sha256
          AND gateway_token.id=$3
          AND gateway_token.gateway_id=$2
          AND gateway_token.revoked_at IS NULL
          AND gateway_token.expires_at>observed.observed_at
          AND gateway_runtime.gateway_id=tunnel.gateway_id
          AND gateway_runtime.service_token_id=$3
          AND gateway_runtime.desired_state<>'disabled'
          AND gateway_runtime.reported_state='ready'
          AND gateway_runtime.last_heartbeat_at IS NOT NULL
          AND gateway_runtime.last_heartbeat_at<=observed.observed_at
          AND gateway_runtime.lease_expires_at>gateway_runtime.last_heartbeat_at
          AND gateway_runtime.lease_expires_at>observed.observed_at
          AND gateway_runtime.policy_generation=tunnel.policy_generation
          AND gateway_runtime.policy_generation>0
          AND gateway_runtime.firewall_generation=gateway_runtime.policy_generation
          AND gateway_runtime.policy_epoch>0
          AND gateway_runtime.active_sessions>0
          AND gateway_runtime.active_sessions<=gateway_runtime.maximum_sessions
        RETURNING tunnel.*`,
      [id, gatewayId, gatewayServiceTokenId, leaseExpiresAt],
    );
    if (result.rows[0]) return tunnelSessionFromRow(result.rows[0]);
    await this.terminateTunnelSession(
      id,
      gatewayId,
      gatewayServiceTokenId,
      'heartbeat_security_state_rejected',
    );
    return null;
  }

  async terminateTunnelSession(
    id: string,
    gatewayId: string | null,
    gatewayServiceTokenId: string | null,
    reason: string,
  ): Promise<TunnelSession | null> {
    if (!this.transactionClient) throw new Error('Tunnel termination requires an active audited transaction');
    const result = await this.pool.query(
      `WITH terminated AS (
         UPDATE tunnel_sessions
         SET status='terminated',ended_at=now(),termination_reason=$4,
             version=version+1,updated_at=now()
         WHERE id=$1
           AND status='active'
           AND ($2::text IS NULL OR gateway_id=$2)
           AND ($3::uuid IS NULL OR gateway_service_token_id=$3)
         RETURNING *
       ), event AS (
         INSERT INTO tunnel_revocation_events(session_id,gateway_id,tunnel_ip,reason)
         SELECT id,gateway_id,tunnel_ip,termination_reason FROM terminated
         ON CONFLICT (session_id) DO NOTHING
       )
       SELECT * FROM terminated`,
      [id, gatewayId, gatewayServiceTokenId, reason],
    );
    return result.rows[0] ? tunnelSessionFromRow(result.rows[0]) : null;
  }

  async terminateTunnelSessionsForGateway(gatewayId: string, reason: string): Promise<number> {
    if (!this.transactionClient) throw new Error('Gateway-wide tunnel termination requires an active audited transaction');
    await this.pool.query(
      `SELECT pg_advisory_xact_lock(
         hashtextextended('gateway-capacity:' || $1::text, 0)
       )`,
      [gatewayId],
    );
    const result = await this.pool.query<{ terminated_count: number }>(
      `WITH terminated AS (
         UPDATE tunnel_sessions
         SET status='terminated',ended_at=now(),termination_reason=$2,
             version=version+1,updated_at=now()
         WHERE gateway_id=$1 AND status='active'
         RETURNING id,gateway_id,tunnel_ip,termination_reason
       ), events AS (
         INSERT INTO tunnel_revocation_events(session_id,gateway_id,tunnel_ip,reason)
         SELECT id,gateway_id,tunnel_ip,termination_reason FROM terminated
         ON CONFLICT (session_id) DO NOTHING
       )
       SELECT count(*)::integer AS terminated_count FROM terminated`,
      [gatewayId, reason],
    );
    return Number(result.rows[0]?.terminated_count ?? 0);
  }

  async listTunnelRevocationEvents(
    gatewayId: string,
    query: TunnelRevocationQuery,
  ): Promise<{ items: TunnelRevocationEvent[]; next_sequence: number }> {
    await this.pool.query('SELECT expire_stale_tunnel_sessions()');
    const result = await this.pool.query(
      `SELECT * FROM tunnel_revocation_events
       WHERE gateway_id=$1 AND sequence>$2
       ORDER BY sequence
       LIMIT $3`,
      [gatewayId, query.after_sequence, query.page_size],
    );
    const items = result.rows.map(tunnelRevocationFromRow);
    return {
      items,
      next_sequence: items.at(-1)?.sequence ?? query.after_sequence,
    };
  }

  async getGatewayPolicyEpoch(): Promise<number> {
    const result = await this.pool.query<{ epoch: string }>(
      'SELECT epoch::text AS epoch FROM gateway_policy_change_epoch WHERE singleton=true',
    );
    const epoch = Number(result.rows[0]?.epoch);
    if (!Number.isSafeInteger(epoch) || epoch < 1) {
      throw new Error('Gateway policy change epoch is missing or outside the safe integer range');
    }
    return epoch;
  }

  async getGatewayPolicyMaterial(gatewayId: string): Promise<GatewayPolicyMaterial> {
    // This method runs inside an audited REPEATABLE READ snapshot. Keep it
    // read-only: the query below already excludes stale sessions, while a
    // global expiry write here could invert the audit-lock/session-row order
    // used by concurrent administrative revocations.
    const sessionResult = await this.pool.query(
      `SELECT tunnel.*
       FROM tunnel_sessions AS tunnel
       JOIN identities AS identity ON identity.id=tunnel.identity_id
       JOIN devices AS device ON device.id=tunnel.device_id
       JOIN device_tunnel_credentials AS credential ON credential.device_id=device.id
        JOIN service_tokens AS gateway_token ON gateway_token.id=tunnel.gateway_service_token_id
        JOIN gateway_runtime_states AS gateway_runtime ON gateway_runtime.gateway_id=tunnel.gateway_id
        WHERE tunnel.gateway_id=$1
          AND tunnel.status='active'
          AND tunnel.application_id IS NOT NULL
          AND tunnel.authorization_expires_at>now()
          AND tunnel.lease_expires_at>now()
         AND identity.status='active'
         AND identity.auth_epoch=tunnel.user_auth_epoch
         AND device.status='active'
         AND device.posture_state='compliant'
         AND device.certificate_status='valid'
         AND device.certificate_revoked_at IS NULL
         AND device.certificate_not_before<=now()
         AND device.certificate_not_after>now()
         AND credential.status='active'
         AND credential.revoked_at IS NULL
         AND credential.not_before<=now()
         AND credential.not_after>now()
         AND credential.certificate_thumbprint_sha256=tunnel.certificate_thumbprint_sha256
          AND gateway_token.gateway_id=tunnel.gateway_id
          AND gateway_token.revoked_at IS NULL
          AND gateway_token.expires_at>now()
          AND gateway_runtime.service_token_id=tunnel.gateway_service_token_id
          AND gateway_runtime.desired_state<>'disabled'
          AND gateway_runtime.reported_state='ready'
          AND gateway_runtime.last_heartbeat_at IS NOT NULL
          AND gateway_runtime.last_heartbeat_at<=now()
          AND gateway_runtime.lease_expires_at>gateway_runtime.last_heartbeat_at
          AND gateway_runtime.lease_expires_at>now()
          AND gateway_runtime.policy_generation=tunnel.policy_generation
          AND gateway_runtime.policy_generation>0
          AND gateway_runtime.firewall_generation=gateway_runtime.policy_generation
          AND gateway_runtime.policy_epoch>0
          AND gateway_runtime.active_sessions>0
          AND gateway_runtime.active_sessions<=gateway_runtime.maximum_sessions
        ORDER BY tunnel.tunnel_ip,tunnel.id`,
      [gatewayId],
    );
    const sessions = sessionResult.rows.map(tunnelSessionFromRow);
    const identityIds = [...new Set(sessions.map((session) => session.identity_id))];
    const deviceIds = [...new Set(sessions.map((session) => session.device_id))];
    const identities = identityIds.length === 0
      ? []
      : (await this.pool.query('SELECT * FROM identities WHERE id=ANY($1::uuid[]) ORDER BY id', [identityIds]))
        .rows.map(identityFromRow);
    const devices = deviceIds.length === 0
      ? []
      : (await this.pool.query('SELECT * FROM devices WHERE id=ANY($1::uuid[]) ORDER BY id', [deviceIds]))
        .rows.map(deviceFromRow);
    const credentials = deviceIds.length === 0
      ? []
      : (await this.pool.query(
        'SELECT * FROM device_tunnel_credentials WHERE device_id=ANY($1::uuid[]) ORDER BY device_id',
        [deviceIds],
      )).rows.map(deviceTunnelCredentialFromRow);
    const gatewayTokenIds = [...new Set(sessions.map((session) => session.gateway_service_token_id))];
    const gatewayTokens = gatewayTokenIds.length === 0
      ? []
      : (await this.pool.query(
        `SELECT id,name,roles,permissions,gateway_id,mtls_certificate_thumbprint_sha256,
                expires_at,last_used_at,revoked_at,created_by,created_at
         FROM service_tokens
         WHERE id=ANY($1::uuid[])
         ORDER BY id`,
        [gatewayTokenIds],
      )).rows.map(serviceTokenFromRow);
    const runtimeResult = await this.pool.query(
      'SELECT * FROM gateway_runtime_states WHERE gateway_id=$1',
      [gatewayId],
    );
    const boundApplicationIds = [...new Set(sessions.map((session) => session.application_id))];
    const applicationResult = boundApplicationIds.length === 0
      ? { rows: [] }
      : await this.pool.query(
        "SELECT * FROM applications WHERE id=ANY($1::uuid[]) AND status='published' ORDER BY id",
        [boundApplicationIds],
      );
    const applications = applicationResult.rows.map(applicationFromRow);
    const applicationIds = applications.map((application) => application.id);
    const policies = applicationIds.length === 0
      ? []
      : (await this.pool.query(
        'SELECT * FROM policies WHERE application_id=ANY($1::uuid[]) ORDER BY application_id,priority DESC,id',
        [applicationIds],
      )).rows.map(policyFromRow);
    return {
      sessions,
      identities,
      devices,
      credentials,
      gateway_tokens: gatewayTokens,
      gateway_runtime_states: runtimeResult.rows.map(gatewayRuntimeStateFromRow),
      applications,
      policies,
    };
  }

  async findReusableGatewayPolicySnapshot(
    gatewayId: string,
    tupleSha256: string,
    validAfter: string,
  ): Promise<GatewayPolicySnapshotRecord | null> {
    const result = await this.pool.query(
      `SELECT * FROM gateway_policy_snapshots
       WHERE gateway_id=$1 AND tuple_sha256=$2 AND expires_at>$3
       ORDER BY generation DESC
       LIMIT 1`,
      [gatewayId, tupleSha256, validAfter],
    );
    return result.rows[0] ? gatewayPolicySnapshotFromRow(result.rows[0]) : null;
  }

  async nextGatewayPolicyGeneration(): Promise<number> {
    const result = await this.pool.query<{ generation: string }>(
      "SELECT nextval('gateway_policy_generation_seq')::text AS generation",
    );
    return Number(result.rows[0]?.generation);
  }

  async createGatewayPolicySnapshot(
    input: CreateGatewayPolicySnapshotInput,
  ): Promise<GatewayPolicySnapshotRecord> {
    if (!this.transactionClient) {
      throw new Error('Gateway policy snapshot creation requires a coherent audited transaction');
    }
    const result = await this.pool.query(
      `INSERT INTO gateway_policy_snapshots(
         id,gateway_id,generation,tuple_sha256,tuple_count,issued_at,expires_at,
         signing_key_id,envelope,created_by_service_token_id
       )
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
       RETURNING *`,
      [
        randomUUID(),
        input.gateway_id,
        input.generation,
        input.tuple_sha256,
        input.tuple_count,
        input.issued_at,
        input.expires_at,
        input.signing_key_id,
        input.envelope,
        input.created_by_service_token_id,
      ],
    );
    return gatewayPolicySnapshotFromRow(result.rows[0]);
  }

  async getGatewayRuntimeState(gatewayId: string): Promise<GatewayRuntimeState | null> {
    const result = await this.pool.query(
      'SELECT * FROM gateway_runtime_states WHERE gateway_id=$1',
      [gatewayId],
    );
    return result.rows[0] ? gatewayRuntimeStateFromRow(result.rows[0]) : null;
  }

  async listGatewayRuntimeStates(): Promise<GatewayRuntimeState[]> {
    const result = await this.pool.query(
      'SELECT * FROM gateway_runtime_states ORDER BY gateway_id',
    );
    return result.rows.map(gatewayRuntimeStateFromRow);
  }

  async heartbeatGatewayRuntime(input: GatewayHeartbeatInput): Promise<GatewayRuntimeState | null> {
    return this.inTransaction(async (client) => {
      await client.query(
        `SELECT pg_advisory_xact_lock(
           hashtextextended('gateway-capacity:' || $1::text, 0)
         )`,
        [input.gateway_id],
      );
      const result = await client.query(
        `WITH observed AS (
           SELECT clock_timestamp() AS observed_at
         ), authorized_token AS (
           SELECT token.id,token.expires_at,observed.observed_at
           FROM service_tokens AS token
           CROSS JOIN observed
           WHERE token.id=$9
             AND token.gateway_id=$1
             AND token.revoked_at IS NULL
             AND token.expires_at>observed.observed_at
         ), valid_active_sessions AS (
           SELECT count(*)::integer AS count
           FROM tunnel_sessions AS tunnel
           JOIN identities AS identity ON identity.id=tunnel.identity_id
           JOIN devices AS device ON device.id=tunnel.device_id
           JOIN device_tunnel_credentials AS credential ON credential.device_id=device.id
           JOIN service_tokens AS gateway_token ON gateway_token.id=tunnel.gateway_service_token_id
           CROSS JOIN observed
           WHERE tunnel.gateway_id=$1
             AND tunnel.status='active'
             AND tunnel.authorization_expires_at>observed.observed_at
             AND tunnel.lease_expires_at>observed.observed_at
             AND identity.status='active'
             AND identity.auth_epoch=tunnel.user_auth_epoch
             AND device.status='active'
             AND device.posture_state='compliant'
             AND device.certificate_status='valid'
             AND device.certificate_revoked_at IS NULL
             AND device.certificate_not_before<=observed.observed_at
             AND device.certificate_not_after>observed.observed_at
             AND credential.status='active'
             AND credential.revoked_at IS NULL
             AND credential.not_before<=observed.observed_at
             AND credential.not_after>observed.observed_at
             AND credential.certificate_thumbprint_sha256=tunnel.certificate_thumbprint_sha256
             AND gateway_token.gateway_id=tunnel.gateway_id
             AND gateway_token.revoked_at IS NULL
             AND gateway_token.expires_at>observed.observed_at
         )
         INSERT INTO gateway_runtime_states(
           gateway_id,reported_state,reported_accepting_new_sessions,
           active_sessions,maximum_sessions,policy_generation,policy_epoch,
           firewall_generation,service_token_id,last_heartbeat_at,
           lease_expires_at,heartbeat_sequence,updated_at
         )
         SELECT
           $1,$2,$3,
           GREATEST(
             $4,
             valid_active_sessions.count
           ),
           $5,$6,$7,$8,authorized_token.id,authorized_token.observed_at,
           LEAST(
             authorized_token.observed_at+make_interval(secs=>$10),
             authorized_token.expires_at
           ),
           1,authorized_token.observed_at
         FROM authorized_token
         CROSS JOIN valid_active_sessions
         ON CONFLICT(gateway_id) DO UPDATE SET
           reported_state=CASE
             WHEN excluded.policy_generation < gateway_runtime_states.policy_generation
               OR excluded.policy_epoch < gateway_runtime_states.policy_epoch
               OR excluded.firewall_generation < gateway_runtime_states.firewall_generation
             THEN 'degraded'
             ELSE excluded.reported_state
           END,
           reported_accepting_new_sessions=CASE
             WHEN excluded.policy_generation < gateway_runtime_states.policy_generation
               OR excluded.policy_epoch < gateway_runtime_states.policy_epoch
               OR excluded.firewall_generation < gateway_runtime_states.firewall_generation
             THEN false
             ELSE excluded.reported_accepting_new_sessions
           END,
           active_sessions=excluded.active_sessions,
           maximum_sessions=excluded.maximum_sessions,
           policy_generation=GREATEST(gateway_runtime_states.policy_generation, excluded.policy_generation),
           policy_epoch=GREATEST(gateway_runtime_states.policy_epoch, excluded.policy_epoch),
           firewall_generation=GREATEST(gateway_runtime_states.firewall_generation, excluded.firewall_generation),
           service_token_id=excluded.service_token_id,
           last_heartbeat_at=excluded.last_heartbeat_at,
           lease_expires_at=excluded.lease_expires_at,
           heartbeat_sequence=gateway_runtime_states.heartbeat_sequence+1,
           updated_at=clock_timestamp()
         RETURNING *`,
        [
          input.gateway_id,
          input.reported_state,
          input.reported_accepting_new_sessions,
          input.active_sessions,
          input.maximum_sessions,
          input.policy_generation,
          input.policy_epoch,
          input.firewall_generation,
          input.service_token_id,
          input.lease_ttl_seconds,
        ],
      );
      return result.rows[0] ? gatewayRuntimeStateFromRow(result.rows[0]) : null;
    });
  }

  async setGatewayDesiredState(
    gatewayId: string,
    desiredState: GatewayRuntimeState['desired_state'],
    expectedControlVersion: number,
  ): Promise<GatewayRuntimeState | null> {
    if (!this.transactionClient) {
      throw new Error('Gateway desired-state changes require an active audited transaction');
    }
    // Serialize drain/disable with assertion redemption. This lock is taken
    // in its own statement so the following READ COMMITTED statement observes
    // every redemption that committed before the administrator transition.
    // Therefore a redemption either sees the new desired state and fails, or
    // commits first and is visible to the disable transaction's session sweep.
    await this.pool.query(
      `SELECT pg_advisory_xact_lock(
         hashtextextended('gateway-capacity:' || $1::text, 0)
       )`,
      [gatewayId],
    );
    const result = await this.pool.query(
      `WITH updated AS (
         UPDATE gateway_runtime_states
         SET desired_state=$2,
             reported_state=CASE
               WHEN $2='active' AND desired_state<>'active' THEN 'unknown'
               ELSE reported_state
             END,
             reported_accepting_new_sessions=CASE
               WHEN $2='active' AND desired_state<>'active' THEN false
               ELSE reported_accepting_new_sessions
             END,
             service_token_id=CASE
               WHEN $2='active' AND desired_state<>'active' THEN NULL
               ELSE service_token_id
             END,
             last_heartbeat_at=CASE
               WHEN $2='active' AND desired_state<>'active' THEN NULL
               ELSE last_heartbeat_at
             END,
             lease_expires_at=CASE
               WHEN $2='active' AND desired_state<>'active' THEN NULL
               ELSE lease_expires_at
             END,
             control_version=control_version+1,
             updated_at=clock_timestamp()
         WHERE gateway_id=$1 AND control_version=$3 AND $3>0
         RETURNING *
       ), inserted AS (
         INSERT INTO gateway_runtime_states(gateway_id,desired_state)
         SELECT $1,$2
         WHERE $3=0 AND NOT EXISTS(
           SELECT 1 FROM gateway_runtime_states WHERE gateway_id=$1
         )
         ON CONFLICT(gateway_id) DO NOTHING
         RETURNING *
       )
       SELECT * FROM updated
       UNION ALL
       SELECT * FROM inserted`,
      [gatewayId, desiredState, expectedControlVersion],
    );
    return result.rows[0] ? gatewayRuntimeStateFromRow(result.rows[0]) : null;
  }

  async listServiceTokens(query: PageRequest): Promise<Page<ServiceTokenRecord>> {
    const values: unknown[] = [];
    const filters: string[] = [];
    if (query.status === 'active') filters.push('revoked_at IS NULL AND expires_at>now()');
    if (query.status === 'revoked') filters.push('revoked_at IS NOT NULL');
    if (query.search) { values.push(`%${query.search}%`); filters.push(`name ILIKE $${values.length}`); }
    return this.page('id,name,roles,permissions,gateway_id,mtls_certificate_thumbprint_sha256,expires_at,last_used_at,revoked_at,created_by,created_at', `FROM service_tokens${filters.length ? ` WHERE ${filters.join(' AND ')}` : ''}`, values, 'created_at DESC,id', query, serviceTokenFromRow);
  }

  async createServiceToken(input: CreateServiceTokenInput): Promise<ServiceTokenRecord> {
    const result = await this.pool.query(
      `INSERT INTO service_tokens(
         id,name,token_hash,roles,permissions,gateway_id,
         mtls_certificate_thumbprint_sha256,expires_at,created_by
       )
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [
        randomUUID(),
        input.name,
        input.token_hash,
        input.roles,
        input.permissions,
        input.gateway_id,
        input.mtls_certificate_thumbprint_sha256,
        input.expires_at,
        input.created_by,
      ],
    );
    return serviceTokenFromRow(result.rows[0]);
  }

  async findServiceTokenByHash(tokenHash: string): Promise<ServiceTokenPrincipalRecord | null> {
    const result = await this.pool.query(
      `SELECT *, revoked_at IS NULL AND expires_at>now() AS active
       FROM service_tokens WHERE token_hash=$1`, [tokenHash],
    );
    const row = result.rows[0];
    return row ? { ...serviceTokenFromRow(row), active: row.active } : null;
  }

  async touchServiceToken(id: string): Promise<void> {
    await this.pool.query(
      `UPDATE service_tokens
       SET last_used_at=now()
       WHERE id=$1
         AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`,
      [id],
    );
  }

  async revokeServiceToken(id: string): Promise<boolean> {
    return this.inTransaction(async (client) => {
      const token = await client.query<{ gateway_id: string | null }>(
        'SELECT gateway_id FROM service_tokens WHERE id=$1',
        [id],
      );
      const gatewayId = token.rows[0]?.gateway_id;
      if (gatewayId) {
        // Use the same ordering as assertion redemption and gateway
        // drain/disable. The revocation trigger can then neither miss an
        // uncommitted redemption nor allow a later redemption to retain a
        // pre-revocation snapshot.
        await client.query(
          `SELECT pg_advisory_xact_lock(
             hashtextextended('gateway-capacity:' || $1::text, 0)
           )`,
          [gatewayId],
        );
      }
      const result = await client.query(
        `WITH revoked AS (
           UPDATE service_tokens
           SET revoked_at=now()
           WHERE id=$1 AND revoked_at IS NULL
           RETURNING id
         ), invalidated_runtime AS (
           UPDATE gateway_runtime_states
           SET reported_state='unavailable',
               reported_accepting_new_sessions=false,
               service_token_id=NULL,
               last_heartbeat_at=NULL,
               lease_expires_at=NULL,
               updated_at=clock_timestamp()
           WHERE service_token_id IN (SELECT id FROM revoked)
           RETURNING gateway_id
         )
         SELECT id FROM revoked`,
        [id],
      );
      return result.rowCount === 1;
    });
  }

  async createArtifact(input: CreateArtifactInput): Promise<ConfigurationArtifact> {
    const result = await this.pool.query(
      `INSERT INTO configuration_artifacts(id,application_id,generation,content,sha256,signature,signature_algorithm,signing_key_id,generated_by_type,generated_by)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
      [input.id, input.application_id, input.generation, input.content, input.sha256, input.signature, input.signature_algorithm,
        input.signing_key_id, input.generated_by_type, input.generated_by],
    );
    return artifactFromRow(result.rows[0]);
  }

  async nextArtifactGeneration(): Promise<number> {
    const result = await this.pool.query<{ generation: string }>(
      "SELECT nextval('configuration_artifact_generation_seq')::text AS generation",
    );
    return Number(result.rows[0]?.generation);
  }

  async listArtifacts(applicationId: string, query: PageRequest): Promise<Page<ConfigurationArtifact>> {
    return this.page('*', 'FROM configuration_artifacts WHERE application_id=$1', [applicationId], 'created_at DESC,id', query, artifactFromRow);
  }

  async createIntegrationEvent(input: CreateIntegrationEventInput): Promise<IntegrationEventRecord> {
    return this.inTransaction(async (client) => {
      const result = await client.query(
        `WITH inserted AS (
           INSERT INTO integration_events(
             event_id,source,event_type,schema_version,aggregate_id,
             aggregate_version,generation,correlation_id,change_id,event_at,
             valid_from,valid_until,payload_digest_sha256,signature,data
           )
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
           ON CONFLICT(event_id) DO NOTHING
           RETURNING *
         ), selected AS (
           SELECT * FROM inserted
           UNION ALL
           SELECT * FROM integration_events WHERE event_id=$1 AND NOT EXISTS (SELECT 1 FROM inserted)
         ), status_upsert AS (
           INSERT INTO integration_source_status(
             source,status,high_water_generation,last_event_id,last_event_at,updated_at
           )
           SELECT source,'healthy',generation,event_id,event_at,clock_timestamp()
           FROM selected
           ON CONFLICT(source) DO UPDATE SET
             status='healthy',
             high_water_generation=GREATEST(
               integration_source_status.high_water_generation,
               excluded.high_water_generation
             ),
             last_event_id=CASE
               WHEN excluded.high_water_generation >= integration_source_status.high_water_generation
               THEN excluded.last_event_id
               ELSE integration_source_status.last_event_id
             END,
             last_event_at=CASE
               WHEN excluded.high_water_generation >= integration_source_status.high_water_generation
               THEN excluded.last_event_at
               ELSE integration_source_status.last_event_at
             END,
             updated_at=clock_timestamp()
           RETURNING source
         )
         SELECT * FROM selected`,
        [
          input.eventId,
          input.source,
          input.type,
          input.schemaVersion,
          input.aggregateId,
          input.aggregateVersion,
          input.generation,
          input.correlationId,
          input.changeId,
          input.eventAt,
          input.validFrom,
          input.validUntil,
          input.payloadDigestSha256,
          input.signature,
          input.data,
        ],
      );
      return integrationEventFromRow(result.rows[0]);
    });
  }

  async upsertIntegrationSnapshot(input: UpsertIntegrationSnapshotInput): Promise<IntegrationSnapshotRecord> {
    return this.inTransaction(async (client) => {
      const result = await client.query(
        `WITH upserted AS (
           INSERT INTO integration_snapshots(
             source,schema_version,source_generation,observed_at,valid_until,
             payload_digest_sha256,signature,data,projection_scope,updated_at
           )
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,clock_timestamp())
           ON CONFLICT(source) DO UPDATE SET
             schema_version=excluded.schema_version,
             source_generation=GREATEST(
               integration_snapshots.source_generation,
               excluded.source_generation
             ),
             observed_at=CASE
               WHEN excluded.source_generation >= integration_snapshots.source_generation
               THEN excluded.observed_at
               ELSE integration_snapshots.observed_at
             END,
             valid_until=CASE
               WHEN excluded.source_generation >= integration_snapshots.source_generation
               THEN excluded.valid_until
               ELSE integration_snapshots.valid_until
             END,
             payload_digest_sha256=CASE
               WHEN excluded.source_generation >= integration_snapshots.source_generation
               THEN excluded.payload_digest_sha256
               ELSE integration_snapshots.payload_digest_sha256
             END,
             signature=CASE
               WHEN excluded.source_generation >= integration_snapshots.source_generation
               THEN excluded.signature
               ELSE integration_snapshots.signature
             END,
              data=CASE
                WHEN excluded.source_generation >= integration_snapshots.source_generation
                THEN excluded.data
                ELSE integration_snapshots.data
              END,
              projection_scope=CASE
                WHEN excluded.source_generation >= integration_snapshots.source_generation
                THEN excluded.projection_scope
                ELSE integration_snapshots.projection_scope
              END,
              updated_at=clock_timestamp()
           RETURNING *
         ), status_upsert AS (
           INSERT INTO integration_source_status(
             source,status,high_water_generation,last_snapshot_generation,last_snapshot_at,updated_at
           )
           SELECT source,'healthy',source_generation,source_generation,observed_at,clock_timestamp()
           FROM upserted
           ON CONFLICT(source) DO UPDATE SET
             status='healthy',
             high_water_generation=GREATEST(
               integration_source_status.high_water_generation,
               excluded.high_water_generation
             ),
             last_snapshot_generation=GREATEST(
               COALESCE(integration_source_status.last_snapshot_generation, 0),
               excluded.last_snapshot_generation
             ),
             last_snapshot_at=CASE
               WHEN excluded.last_snapshot_generation >= COALESCE(integration_source_status.last_snapshot_generation, 0)
               THEN excluded.last_snapshot_at
               ELSE integration_source_status.last_snapshot_at
             END,
             updated_at=clock_timestamp()
           RETURNING source
         )
         SELECT * FROM upserted`,
        [
          input.source,
          input.schemaVersion,
          input.sourceGeneration,
          input.observedAt,
          input.validUntil,
          input.payloadDigestSha256,
          input.signature,
          input.data,
          input.projectionScope ?? null,
        ],
      );
      return integrationSnapshotFromRow(result.rows[0]);
    });
  }

  async getIntegrationSnapshot(source: string): Promise<IntegrationSnapshotRecord | null> {
    const result = await this.pool.query(
      'SELECT * FROM integration_snapshots WHERE source=$1',
      [source],
    );
    return result.rows[0] ? integrationSnapshotFromRow(result.rows[0]) : null;
  }

  async getIntegrationSourceStatus(source: string): Promise<IntegrationSourceStatus> {
    const result = await this.pool.query(
      'SELECT * FROM integration_source_status WHERE source=$1',
      [source],
    );
    return result.rows[0]
      ? integrationSourceStatusFromRow(result.rows[0])
      : {
        source,
        status: 'unknown',
        highWaterGeneration: 0,
        lastEventId: null,
        lastEventAt: null,
        lastSnapshotGeneration: null,
        lastSnapshotAt: null,
        deadLetterCount: 0,
        lastErrorCode: null,
        updatedAt: null,
      };
  }

  async listIntegrationWebhookSubscriptions(query: PageRequest): Promise<Page<IntegrationWebhookSubscription>> {
    const values: unknown[] = [];
    const filters: string[] = [];
    if (query.status) { values.push(query.status); filters.push(`status=$${values.length}`); }
    if (query.search) { values.push(`%${query.search}%`); filters.push(`(source ILIKE $${values.length} OR url ILIKE $${values.length})`); }
    return this.page('*', `FROM integration_webhook_subscriptions${filters.length ? ` WHERE ${filters.join(' AND ')}` : ''}`, values, 'source ASC,created_at DESC,id', query, integrationWebhookSubscriptionFromRow);
  }

  async createIntegrationWebhookSubscription(input: CreateIntegrationWebhookSubscriptionInput): Promise<IntegrationWebhookSubscription> {
    const result = await this.pool.query(
      `INSERT INTO integration_webhook_subscriptions(
         id,source,url,event_types,status,signing_key_id,mtls_identity
       )
       VALUES($1,$2,$3,$4,'draft',$5,$6)
       RETURNING *`,
      [randomUUID(), input.source, input.url, input.eventTypes, input.signingKeyId, input.mtlsIdentity],
    );
    return integrationWebhookSubscriptionFromRow(result.rows[0]);
  }

  async getIntegrationWebhookSubscription(id: string): Promise<IntegrationWebhookSubscription | null> {
    const result = await this.pool.query(
      'SELECT * FROM integration_webhook_subscriptions WHERE id=$1',
      [id],
    );
    return result.rows[0] ? integrationWebhookSubscriptionFromRow(result.rows[0]) : null;
  }

  async replaceIntegrationWebhookSubscription(
    id: string,
    input: ReplaceIntegrationWebhookSubscriptionInput,
  ): Promise<IntegrationWebhookSubscription | null> {
    const result = await this.pool.query(
      `UPDATE integration_webhook_subscriptions
       SET source=$2,url=$3,event_types=$4,status=$5,signing_key_id=$6,
           mtls_identity=$7,version=version+1,updated_at=clock_timestamp()
       WHERE id=$1 AND version=$8
       RETURNING *`,
      [id, input.source, input.url, input.eventTypes, input.status, input.signingKeyId, input.mtlsIdentity, input.expectedVersion],
    );
    return result.rows[0] ? integrationWebhookSubscriptionFromRow(result.rows[0]) : null;
  }

  async deleteIntegrationWebhookSubscription(
    id: string,
    expectedVersion?: number,
  ): Promise<boolean> {
    const result = await this.pool.query(
      `DELETE FROM integration_webhook_subscriptions
       WHERE id=$1 AND ($2::integer IS NULL OR version=$2)`,
      [id, expectedVersion ?? null],
    );
    return result.rowCount === 1;
  }

  async appendAudit(input: AuditInput, hmacKey: string): Promise<AuditEvent> {
    return this.inTransaction(async (client) => {
      await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_ADVISORY_LOCK]);
      const previousResult = await client.query<{ event_hash: string }>('SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1');
      const base: Omit<AuditEvent, 'sequence' | 'event_hash'> = {
        id: randomUUID(),
        occurred_at: input.occurred_at ?? new Date().toISOString(),
        request_id: input.request_id ?? null,
        actor_type: input.actor_type,
        actor_id: input.actor_id,
        action: input.action,
        resource_type: input.resource_type,
        resource_id: input.resource_id ?? null,
        result: input.result,
        source_ip: input.source_ip ?? null,
        details: input.details ?? {},
        previous_hash: previousResult.rows[0]?.event_hash ?? '0'.repeat(64),
      };
      const eventHash = hmacSha256(auditMaterial(base), hmacKey);
      const result = await client.query(
        `INSERT INTO audit_events(id,occurred_at,request_id,actor_type,actor_id,action,resource_type,resource_id,result,source_ip,details,previous_hash,event_hash)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`,
        [base.id, base.occurred_at, base.request_id, base.actor_type, base.actor_id, base.action, base.resource_type, base.resource_id,
          base.result, base.source_ip, base.details, base.previous_hash, eventHash],
      );
      return auditFromRow(result.rows[0]);
    });
  }

  async listAudit(query: AuditQuery): Promise<Page<AuditEvent>> {
    const values: unknown[] = [];
    const filters: string[] = [];
    if (query.actor_id) { values.push(query.actor_id); filters.push(`actor_id=$${values.length}`); }
    if (query.action) { values.push(query.action); filters.push(`action=$${values.length}`); }
    if (query.resource_type) { values.push(query.resource_type); filters.push(`resource_type=$${values.length}`); }
    if (query.search) { values.push(`%${query.search}%`); filters.push(`(action ILIKE $${values.length} OR actor_id ILIKE $${values.length} OR resource_id ILIKE $${values.length})`); }
    return this.page('*', `FROM audit_events${filters.length ? ` WHERE ${filters.join(' AND ')}` : ''}`, values, 'sequence DESC', query, auditFromRow);
  }

  async verifyAudit(hmacKey: string, batchSize: number): Promise<AuditVerification> {
    const totalResult = await this.pool.query<{ total: string }>('SELECT count(*)::text AS total FROM audit_events');
    const totalEvents = Number(totalResult.rows[0]?.total ?? 0);
    let previousHash = '0'.repeat(64);
    let checkedEvents = 0;
    let afterSequence = 0;
    for (;;) {
      const result = await this.pool.query('SELECT * FROM audit_events WHERE sequence > $1 ORDER BY sequence ASC LIMIT $2', [afterSequence, batchSize]);
      for (const row of result.rows) {
        const event = auditFromRow(row);
        const expected = hmacSha256(auditMaterial({ ...event, previous_hash: previousHash }), hmacKey);
        checkedEvents += 1;
        if (event.previous_hash !== previousHash || event.event_hash !== expected) {
          return { valid: false, complete: true, checked_events: checkedEvents, total_events: totalEvents, first_invalid_sequence: event.sequence, head_hash: previousHash };
        }
        previousHash = event.event_hash;
        afterSequence = event.sequence;
      }
      if (result.rows.length < batchSize) break;
    }
    return { valid: true, complete: true, checked_events: checkedEvents, total_events: totalEvents, first_invalid_sequence: null, head_hash: previousHash };
  }
}
