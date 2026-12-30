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
  DeviceUninstallCredential,
  DeviceTunnelCredential,
  GatewayPolicyEnvelope,
  GatewayPolicySnapshotRecord,
  GatewayRuntimeState,
  Identity,
  IdentityMfa,
  IdentityWithCredential,
  IntegrationEventRecord,
  IntegrationSnapshotRecord,
  IntegrationSourceStatus,
  IntegrationWebhookSubscription,
  JsonObject,
  JsonValue,
  Page,
  PageRequest,
  Policy,
  PqcCapabilityEvidence,
  ServiceTokenRecord,
  TunnelAssertionRecord,
  TunnelRevocationEvent,
  TunnelSession,
} from '../types.js';

export interface CreateIdentityInput {
  username: string;
  display_name: string;
  kind: Identity['kind'];
  status: Identity['status'];
  groups: string[];
  roles: string[];
  attributes: JsonObject;
  password_hash?: string;
}

export interface ReplaceIdentityInput extends Omit<CreateIdentityInput, 'password_hash'> {
  expected_version: number;
  password_hash?: string;
  invalidate_sessions: boolean;
}

export interface CreateDeviceInput {
  external_id: string;
  hostname: string;
  serial_number: string | null;
  owner_identity_id: string | null;
  device_group: string;
  certificate_serial: string;
  certificate_status: Device['certificate_status'];
  certificate_not_before: string;
  certificate_not_after: string;
  certificate_revoked_at: string | null;
  posture_state: Device['posture_state'];
  status: Device['status'];
  attributes: JsonObject;
  last_seen_at: string | null;
}

export interface ReplaceDeviceInput extends CreateDeviceInput {
  expected_version: number;
}

export interface ConsumeDeviceBootstrapAuthorizationInput {
  authorization_hash: string;
  device_id: string;
  issued_at: string;
  expires_at: string;
}

export interface CreateApplicationInput {
  /** Optional pre-approved canonical UUID shared with HexShield and HexDNS. */
  id?: string;
  name: string;
  fqdn: string;
  business_owner: string;
  technical_owner: string;
  criticality: Application['criticality'];
  status: Application['status'];
  vip_address: string | null;
  listener_protocol: Application['listener_protocol'];
  listener_port: number;
  backends: Application['backends'];
  tls_mode: Application['tls_mode'];
  certificate_profile: string;
  logging_profile: Application['logging_profile'];
  metadata: JsonObject;
}

export interface ReplaceApplicationInput extends CreateApplicationInput {
  deployment_binding?: { generation: number | null; change_id: string };
  expected_version: number;
}

export interface CreatePolicyInput {
  application_id: string;
  name: string;
  description: string;
  effect: Policy['effect'];
  priority: number;
  enabled: boolean;
  principal_mode: Policy['principal_mode'];
  allowed_identity_ids: string[];
  allowed_user_groups: string[];
  allowed_device_ids: string[];
  allowed_device_groups: string[];
  allowed_source_zones: string[];
  required_posture: Policy['required_posture'];
  require_mfa: boolean;
  session_ttl_seconds: number;
  conditions: Policy['conditions'];
}

export interface ReplacePolicyInput extends CreatePolicyInput {
  expected_version: number;
}

export interface CreateChangeRequestInput {
  title: string;
  description: string;
  resource_type: ChangeRequest['resource_type'];
  resource_id: string | null;
  external_change_id: string;
  evidence_sha256: string;
  proposed_change: JsonObject;
  rollback_plan: JsonValue;
  requested_by: string;
  implementation_start: string;
  implementation_end: string;
}

export interface TransitionChangeRequestInput {
  status: ChangeRequest['status'];
  expected_version: number;
  approved_by: string | null;
  approval_comment: string | null;
}

export interface CreateSessionInput {
  identity_id: string;
  auth_epoch: number;
  token_hash: string;
  roles: string[];
  authentication_methods: string[];
  authenticated_at: string;
  mfa_authenticated_at: string | null;
  admin_device_id?: string | null;
  expires_at: string;
  created_ip: string | null;
  user_agent: string | null;
}

export interface CreateDemoDeviceActivationCodeInput {
  device_id: string;
  token_hash: string;
  approved_source_ip: string;
  expires_at: string;
  created_by: string;
}

export interface RedeemDemoDeviceActivationCodeInput {
  activation_token_hash: string;
  source_ip: string;
  trusted_nat_source?: boolean;
  onboarding_token_hash: string;
  onboarding_expires_at: string;
}

export interface RedeemDemoClientCommissioningInput {
  activation_token_hash: string;
  source_ip: string;
  trusted_nat_source?: boolean;
}

export interface UpdateDemoOnboardingSessionInput {
  expected_state: DemoOnboardingSession['state'];
  state: DemoOnboardingSession['state'];
  identity_id?: string | null;
}

export interface UpsertDemoClientPackageInput {
  device_id: string;
  release_id: string;
  binding_sha256: string;
  uninstall_credential_version: number;
  expected_device_version: number;
  filename: string;
  relative_path: string;
  sha256: string;
  size_bytes: number;
  registered_by: string;
}

export interface UpsertDemoGenericClientPackageInput {
  filename: string;
  relative_path: string;
  sha256: string;
  size_bytes: number;
  registered_by: string;
}

export interface CreateDeviceUninstallCredentialInput {
  device_id: string;
  verifier_format: DeviceUninstallCredential['verifier_format'];
  verifier_iterations: number;
  verifier_salt_base64url: string;
  verifier_base64url: string;
  generated_by: string;
}

export interface RotateDeviceUninstallCredentialInput extends CreateDeviceUninstallCredentialInput {
  expected_version: number;
}

export interface CreateDemoDeviceInstallationReleaseInput {
  device_id: string;
  expected_device_version: number;
  binding_sha256: string;
  uninstall_credential_version: number;
  bootstrap_expires_at: string;
  generated_by: string;
}

export interface CreateDemoOidcAuthorizationCodeInput {
  code_hash: string;
  provider_session_id: string;
  identity_id: string;
  device_id: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  nonce: string;
  mfa_authenticated_at: string;
  expires_at: string;
}

export interface ConsumeDemoOidcAuthorizationCodeInput {
  code_hash: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
}

export interface CreateDemoOidcAccessTokenInput {
  token_hash: string;
  provider_session_id: string;
  identity_id: string;
  device_id: string;
  client_id: string;
  expires_at: string;
}

export interface CreateDemoPortalLaunchTokenInput {
  token_hash: string;
  device_id: string;
  return_uri: string;
  expires_at: string;
}

export interface CreatePqcCapabilityEvidenceInput {
  artifact_sha256: string;
  artifact_name: string;
  verifier_name: string;
  verifier_key_id: string;
  verified_at: string;
  valid_until: string;
  evidence: JsonObject;
}

export interface UpsertDeviceTunnelCredentialInput {
  certificate_thumbprint_sha256: string;
  public_key_spki_sha256: string | null;
  status: DeviceTunnelCredential['status'];
  not_before: string;
  not_after: string;
  revoked_at: string | null;
  expected_version?: number;
}

export interface RecordDeviceCertificateGenerationInput {
  certificate_serial: string;
  certificate_thumbprint_sha256: string | null;
  public_key_spki_sha256: string | null;
  status: DeviceCertificateGeneration['status'];
  not_before: string;
  not_after: string;
  revoked_at: string | null;
}

export interface RecordDevicePostureAssessmentInput {
  report: {
    id: string;
    device_id: string;
    generation: number;
    nonce_sha256: string;
    certificate_thumbprint_sha256: string;
    observed_at: string;
    compared_to_report_id: string | null;
    report_sha256: string;
    measurements: JsonObject;
    assessment: DevicePostureReport['assessment'];
    auto_quarantined: boolean;
    correlation_id: string;
  };
  findings: Array<{
    id: string;
    code: string;
    severity: DevicePostureFinding['severity'];
    disposition: DevicePostureFinding['disposition'];
    field: string;
    previous_value: JsonValue;
    current_value: JsonValue;
    title: string;
    guidance: string;
    re_enrollment_required: boolean;
  }>;
}

export interface AcknowledgeDevicePostureFindingInput {
  expected_version: number;
  acknowledged_by: string;
  acknowledgement_note: string;
}

export interface CreateTunnelAssertionRecordInput {
  deployment_change_id?: string | null;
  id: string;
  identity_id: string;
  user_auth_epoch: number;
  auth_session_id: string;
  device_id: string;
  application_id: string;
  certificate_thumbprint_sha256: string;
  tunnel_instance_id: string;
  gateway_id: string;
  client_nonce_sha256: string;
  authentication_methods: string[];
  mfa_authenticated_at: string;
  policy_generation: number;
  source_zone: string;
  token_sha256: string;
  issued_at: string;
  not_before: string;
  expires_at: string;
}

export interface SessionPrincipalRecord {
  session: AuthSession;
  identity: Identity;
  identity_auth_epoch: number;
}

export interface CreateServiceTokenInput {
  name: string;
  token_hash: string;
  roles: string[];
  permissions: string[];
  gateway_id: string | null;
  mtls_certificate_thumbprint_sha256: string | null;
  expires_at: string;
  created_by: string | null;
}

export interface RedeemTunnelAssertionAndCreateSessionInput {
  deployment_change_id?: string | null;
  assertion_id: string;
  token_sha256: string;
  gateway_id: string;
  gateway_service_token_id: string;
  tunnel_instance_id: string;
  application_id: string;
  tunnel_ip: string;
  transport?: TunnelSession['transport'];
  authorization_expires_at: string;
  lease_expires_at: string;
}

export interface TunnelRevocationQuery {
  after_sequence: number;
  page_size: number;
}

export interface GatewayPolicyMaterial {
  sessions: TunnelSession[];
  identities: Identity[];
  devices: Device[];
  credentials: DeviceTunnelCredential[];
  gateway_tokens: ServiceTokenRecord[];
  gateway_runtime_states: GatewayRuntimeState[];
  applications: Application[];
  policies: Policy[];
}

export interface CreateGatewayPolicySnapshotInput {
  gateway_id: string;
  generation: number;
  tuple_sha256: string;
  tuple_count: number;
  issued_at: string;
  expires_at: string;
  signing_key_id: string;
  envelope: GatewayPolicyEnvelope;
  created_by_service_token_id: string;
}

export interface GatewayHeartbeatInput {
  gateway_id: string;
  service_token_id: string;
  reported_state: Exclude<GatewayRuntimeState['reported_state'], 'unknown'>;
  reported_accepting_new_sessions: boolean;
  active_sessions: number;
  maximum_sessions: number;
  policy_generation: number;
  policy_epoch: number;
  firewall_generation: number;
  lease_ttl_seconds: number;
}

export interface ServiceTokenPrincipalRecord extends ServiceTokenRecord {
  active: boolean;
}

export interface CreateArtifactInput {
  id: string;
  application_id: string;
  generation: number;
  content: JsonObject;
  sha256: string;
  signature: string;
  signature_algorithm: 'Ed25519' | 'SignedEnvelopeV2';
  signing_key_id: string;
  generated_by_type: 'identity' | 'service';
  generated_by: string;
}

export interface CreateIntegrationEventInput {
  eventId: string;
  source: string;
  type: string;
  schemaVersion: number;
  aggregateId: string;
  aggregateVersion: number;
  generation: number;
  correlationId: string;
  changeId: string | null;
  eventAt: string;
  validFrom: string;
  validUntil: string | null;
  payloadDigestSha256: string;
  signature: JsonObject;
  data: JsonObject;
}

export interface UpsertIntegrationSnapshotInput {
  source: string;
  schemaVersion: number;
  sourceGeneration: number;
  observedAt: string;
  validUntil: string | null;
  payloadDigestSha256: string;
  signature: JsonObject;
  data: JsonObject;
  projectionScope?: JsonObject | null;
}

export interface CreateIntegrationWebhookSubscriptionInput {
  source: string;
  url: string;
  eventTypes: string[];
  signingKeyId: string;
  mtlsIdentity: string;
}

export interface ReplaceIntegrationWebhookSubscriptionInput extends CreateIntegrationWebhookSubscriptionInput {
  expectedVersion: number;
  status: IntegrationWebhookSubscription['status'];
}

export interface AuditQuery extends PageRequest {
  actor_id?: string;
  action?: string;
  resource_type?: string;
}

export interface AuditVerification {
  valid: boolean;
  complete: boolean;
  checked_events: number;
  total_events: number;
  first_invalid_sequence: number | null;
  head_hash: string;
}

export interface ControlPlaneStore {
  ping(): Promise<boolean>;
  close(): Promise<void>;
  auditedMutation<T>(input: AuditInput, hmacKey: string, operation: (transaction: ControlPlaneStore) => Promise<T>): Promise<T>;
  auditedSnapshot<T>(input: AuditInput, hmacKey: string, operation: (transaction: ControlPlaneStore) => Promise<T>): Promise<T>;
  getAppliedMigrations(): Promise<Record<string, string>>;
  hasAnyAdmin(): Promise<boolean>;
  hasOtherActiveAdmin(identityId: string): Promise<boolean>;

  findIdentityByUsername(username: string): Promise<IdentityWithCredential | null>;
  findIdentityCredentialById(id: string): Promise<IdentityWithCredential | null>;
  getIdentity(id: string): Promise<Identity | null>;
  listIdentities(query: PageRequest): Promise<Page<Identity>>;
  createIdentity(input: CreateIdentityInput): Promise<Identity>;
  replaceIdentity(id: string, input: ReplaceIdentityInput): Promise<Identity | null>;
  recordLoginFailure(identityId: string): Promise<void>;
  clearLoginFailures(identityId: string): Promise<void>;
  getIdentityMfa(identityId: string): Promise<IdentityMfa | null>;
  upsertIdentityMfa(identityId: string, encryptedSecret: string): Promise<IdentityMfa>;
  confirmIdentityMfa(identityId: string, usedStep: number): Promise<boolean>;
  consumeIdentityMfaStep(identityId: string, usedStep: number): Promise<boolean>;
  bumpIdentityAuthEpoch(identityId: string): Promise<number>;

  getDevice(id: string): Promise<Device | null>;
  listDevices(query: PageRequest): Promise<Page<Device>>;
  createDevice(input: CreateDeviceInput): Promise<Device>;
  replaceDevice(id: string, input: ReplaceDeviceInput): Promise<Device | null>;
  getDeviceTunnelCredential(deviceId: string): Promise<DeviceTunnelCredential | null>;
  findDeviceTunnelCredentialByThumbprint(thumbprintSha256: string): Promise<DeviceTunnelCredential | null>;
  upsertDeviceTunnelCredential(deviceId: string, input: UpsertDeviceTunnelCredentialInput): Promise<DeviceTunnelCredential | null>;
  recordDeviceCertificateGeneration(
    deviceId: string,
    input: RecordDeviceCertificateGenerationInput,
  ): Promise<DeviceCertificateGeneration | null>;
  listRevokedDeviceCertificateGenerations(query: PageRequest): Promise<Page<DeviceCertificateGeneration>>;
  consumeDeviceBootstrapAuthorization(input: ConsumeDeviceBootstrapAuthorizationInput): Promise<boolean>;
  getLatestDevicePostureReport(deviceId: string): Promise<DevicePostureReport | null>;
  listDevicePostureReports(deviceId: string, query: PageRequest): Promise<Page<DevicePostureReport>>;
  listDevicePostureFindings(deviceId: string, query: PageRequest): Promise<Page<DevicePostureFinding>>;
  getDevicePostureFinding(deviceId: string, findingId: string): Promise<DevicePostureFinding | null>;
  recordDevicePostureAssessment(input: RecordDevicePostureAssessmentInput): Promise<{
    report: DevicePostureReport;
    findings: DevicePostureFinding[];
  } | null>;
  acknowledgeDevicePostureFinding(
    deviceId: string,
    findingId: string,
    input: AcknowledgeDevicePostureFindingInput,
  ): Promise<DevicePostureFinding | null>;

  getApplication(id: string): Promise<Application | null>;
  lockApplications(ids: string[]): Promise<Application[]>;
  findApplicationByFqdn(fqdn: string): Promise<Application | null>;
  listApplications(query: PageRequest): Promise<Page<Application>>;
  createApplication(input: CreateApplicationInput): Promise<Application>;
  replaceApplication(id: string, input: ReplaceApplicationInput): Promise<Application | null>;

  getPolicy(id: string): Promise<Policy | null>;
  listPolicies(query: PageRequest & { application_id?: string }): Promise<Page<Policy>>;
  listPoliciesForApplication(applicationId: string): Promise<Policy[]>;
  createPolicy(input: CreatePolicyInput): Promise<Policy>;
  replacePolicy(id: string, input: ReplacePolicyInput): Promise<Policy | null>;

  getChangeRequest(id: string): Promise<ChangeRequest | null>;
  listChangeRequests(query: PageRequest): Promise<Page<ChangeRequest>>;
  createChangeRequest(input: CreateChangeRequestInput): Promise<ChangeRequest>;
  transitionChangeRequest(id: string, input: TransitionChangeRequestInput): Promise<ChangeRequest | null>;
  hasApprovedChangeRequest(resourceType: ChangeRequest['resource_type'], resourceId: string): Promise<boolean>;

  createSession(input: CreateSessionInput): Promise<AuthSession | null>;
  findSessionByTokenHash(tokenHash: string): Promise<SessionPrincipalRecord | null>;
  revokeSession(id: string): Promise<boolean>;
  revokeAllIdentitySessions(identityId: string): Promise<number>;
  createDemoDeviceActivationCode(input: CreateDemoDeviceActivationCodeInput): Promise<DemoDeviceActivationCode>;
  getLatestDemoDeviceActivationCode(deviceId: string): Promise<DemoDeviceActivationCode | null>;
  redeemDemoDeviceActivationCode(input: RedeemDemoDeviceActivationCodeInput): Promise<DemoOnboardingSession | null>;
  redeemDemoClientCommissioning(input: RedeemDemoClientCommissioningInput): Promise<DemoOnboardingSession | null>;
  findDemoOnboardingSessionByTokenHash(tokenHash: string): Promise<DemoOnboardingSession | null>;
  updateDemoOnboardingSession(id: string, input: UpdateDemoOnboardingSessionInput): Promise<DemoOnboardingSession | null>;
  upsertDemoClientPackage(input: UpsertDemoClientPackageInput): Promise<DemoClientPackage | null>;
  getDemoClientPackage(deviceId: string): Promise<DemoClientPackage | null>;
  upsertDemoGenericClientPackage(input: UpsertDemoGenericClientPackageInput): Promise<DemoGenericClientPackage>;
  getDemoGenericClientPackage(): Promise<DemoGenericClientPackage | null>;
  getDeviceUninstallCredential(deviceId: string): Promise<DeviceUninstallCredential | null>;
  createDeviceUninstallCredential(input: CreateDeviceUninstallCredentialInput): Promise<DeviceUninstallCredential | null>;
  rotateDeviceUninstallCredential(input: RotateDeviceUninstallCredentialInput): Promise<DeviceUninstallCredential | null>;
  createDemoDeviceInstallationRelease(input: CreateDemoDeviceInstallationReleaseInput): Promise<DemoDeviceInstallationRelease | null>;
  getLatestDemoDeviceInstallationRelease(deviceId: string): Promise<DemoDeviceInstallationRelease | null>;
  createDemoOidcAuthorizationCode(input: CreateDemoOidcAuthorizationCodeInput): Promise<DemoOidcAuthorizationCode>;
  consumeDemoOidcAuthorizationCode(input: ConsumeDemoOidcAuthorizationCodeInput): Promise<DemoOidcAuthorizationCode | null>;
  createDemoOidcAccessToken(input: CreateDemoOidcAccessTokenInput): Promise<DemoOidcAccessToken>;
  findDemoOidcAccessTokenByHash(tokenHash: string): Promise<DemoOidcAccessToken | null>;
  bindDemoOidcAccessToken(tokenHash: string, clientSessionId: string): Promise<boolean>;
  revokeDemoOidcAccessToken(tokenHash: string): Promise<boolean>;
  createDemoPortalLaunchToken(input: CreateDemoPortalLaunchTokenInput): Promise<DemoPortalLaunchToken>;
  consumeDemoPortalLaunchToken(tokenHash: string, portalSessionTokenHash: string): Promise<DemoPortalLaunchToken | null>;
  findDemoPortalLaunchTokenByHash(tokenHash: string): Promise<DemoPortalLaunchToken | null>;
  createPqcCapabilityEvidence(input: CreatePqcCapabilityEvidenceInput): Promise<PqcCapabilityEvidence>;
  getLatestPqcCapabilityEvidence(): Promise<PqcCapabilityEvidence | null>;
  getLatestArtifactGeneration(): Promise<number | null>;
  createTunnelAssertionRecord(input: CreateTunnelAssertionRecordInput): Promise<TunnelAssertionRecord | null>;
  redeemTunnelAssertionAndCreateSession(input: RedeemTunnelAssertionAndCreateSessionInput): Promise<TunnelSession | null>;
  getTunnelSession(id: string): Promise<TunnelSession | null>;
  listTunnelSessions(query: PageRequest & { gateway_id?: string }): Promise<Page<TunnelSession>>;
  heartbeatTunnelSession(
    id: string,
    gatewayId: string,
    gatewayServiceTokenId: string,
    leaseExpiresAt: string,
  ): Promise<TunnelSession | null>;
  terminateTunnelSession(
    id: string,
    gatewayId: string | null,
    gatewayServiceTokenId: string | null,
    reason: string,
  ): Promise<TunnelSession | null>;
  terminateTunnelSessionsForGateway(gatewayId: string, reason: string): Promise<number>;
  listTunnelRevocationEvents(
    gatewayId: string,
    query: TunnelRevocationQuery,
  ): Promise<{ items: TunnelRevocationEvent[]; next_sequence: number }>;
  getGatewayPolicyEpoch(): Promise<number>;
  getGatewayPolicyMaterial(gatewayId: string): Promise<GatewayPolicyMaterial>;
  findReusableGatewayPolicySnapshot(
    gatewayId: string,
    tupleSha256: string,
    validAfter: string,
  ): Promise<GatewayPolicySnapshotRecord | null>;
  nextGatewayPolicyGeneration(): Promise<number>;
  createGatewayPolicySnapshot(input: CreateGatewayPolicySnapshotInput): Promise<GatewayPolicySnapshotRecord>;
  getGatewayRuntimeState(gatewayId: string): Promise<GatewayRuntimeState | null>;
  listGatewayRuntimeStates(): Promise<GatewayRuntimeState[]>;
  heartbeatGatewayRuntime(input: GatewayHeartbeatInput): Promise<GatewayRuntimeState | null>;
  setGatewayDesiredState(
    gatewayId: string,
    desiredState: GatewayRuntimeState['desired_state'],
    expectedControlVersion: number,
  ): Promise<GatewayRuntimeState | null>;

  listServiceTokens(query: PageRequest): Promise<Page<ServiceTokenRecord>>;
  createServiceToken(input: CreateServiceTokenInput): Promise<ServiceTokenRecord>;
  findServiceTokenByHash(tokenHash: string): Promise<ServiceTokenPrincipalRecord | null>;
  touchServiceToken(id: string): Promise<void>;
  revokeServiceToken(id: string): Promise<boolean>;

  createArtifact(input: CreateArtifactInput): Promise<ConfigurationArtifact>;
  nextArtifactGeneration(): Promise<number>;
  listArtifacts(applicationId: string, query: PageRequest): Promise<Page<ConfigurationArtifact>>;

  createIntegrationEvent(input: CreateIntegrationEventInput): Promise<IntegrationEventRecord>;
  upsertIntegrationSnapshot(input: UpsertIntegrationSnapshotInput): Promise<IntegrationSnapshotRecord>;
  getIntegrationSnapshot(source: string): Promise<IntegrationSnapshotRecord | null>;
  getIntegrationSourceStatus(source: string): Promise<IntegrationSourceStatus>;
  listIntegrationWebhookSubscriptions(query: PageRequest): Promise<Page<IntegrationWebhookSubscription>>;
  createIntegrationWebhookSubscription(input: CreateIntegrationWebhookSubscriptionInput): Promise<IntegrationWebhookSubscription>;
  getIntegrationWebhookSubscription(id: string): Promise<IntegrationWebhookSubscription | null>;
  replaceIntegrationWebhookSubscription(id: string, input: ReplaceIntegrationWebhookSubscriptionInput): Promise<IntegrationWebhookSubscription | null>;
  deleteIntegrationWebhookSubscription(id: string, expectedVersion?: number): Promise<boolean>;

  appendAudit(input: AuditInput, hmacKey: string): Promise<AuditEvent>;
  listAudit(query: AuditQuery): Promise<Page<AuditEvent>>;
  verifyAudit(hmacKey: string, batchSize: number): Promise<AuditVerification>;
}
