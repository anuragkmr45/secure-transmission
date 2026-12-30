export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
export type JsonObject = { [key: string]: JsonValue };

export interface PageRequest {
  page: number;
  page_size: number;
  search?: string;
  status?: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface Identity {
  id: string;
  username: string;
  display_name: string;
  kind: 'user' | 'service';
  status: 'active' | 'disabled' | 'locked';
  groups: string[];
  roles: string[];
  attributes: JsonObject;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface IdentityWithCredential extends Identity {
  password_hash: string | null;
  locked_until: string | null;
  auth_epoch: number;
}

export interface Device {
  id: string;
  external_id: string;
  hostname: string;
  serial_number: string | null;
  owner_identity_id: string | null;
  device_group: string;
  certificate_serial: string;
  certificate_status: 'valid' | 'revoked';
  certificate_not_before: string;
  certificate_not_after: string;
  certificate_revoked_at: string | null;
  posture_state: 'compliant' | 'noncompliant' | 'unknown';
  status: 'active' | 'revoked' | 'lost' | 'quarantined' | 'retired';
  attributes: JsonObject;
  last_seen_at: string | null;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface BackendTarget {
  name: string;
  host: string;
  port: number;
  protocol: 'http' | 'https';
  health_check_path?: string;
}

export interface Application {
  approved_deployment_generation?: number | null;
  deployment_high_water?: number;
  deployment_change_id?: string | null;
  id: string;
  name: string;
  fqdn: string;
  business_owner: string;
  technical_owner: string;
  criticality: 'low' | 'medium' | 'high' | 'critical';
  status: 'draft' | 'security_review' | 'network_review' | 'approved' | 'published' | 'suspended' | 'retired';
  vip_address: string | null;
  listener_protocol: 'tcp';
  listener_port: number;
  backends: BackendTarget[];
  tls_mode: 'edge_tls' | 'reencrypt' | 'mtls';
  certificate_profile: string;
  logging_profile: 'minimal' | 'standard' | 'full';
  metadata: JsonObject;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface PolicyConditions {
  not_before?: string;
  not_after?: string;
  days_of_week_utc?: number[];
}

export type PolicyPrincipalMode =
  | 'ANY_AUTHENTICATED_ON_DEVICE'
  | 'SELECTED_IDENTITIES'
  | 'SELECTED_GROUPS'
  | 'SELECTED_IDENTITIES_OR_GROUPS';

export interface Policy {
  id: string;
  application_id: string;
  name: string;
  description: string;
  effect: 'allow' | 'deny';
  priority: number;
  enabled: boolean;
  principal_mode: PolicyPrincipalMode;
  allowed_identity_ids: string[];
  allowed_user_groups: string[];
  allowed_device_ids: string[];
  allowed_device_groups: string[];
  allowed_source_zones: string[];
  required_posture: 'compliant' | 'noncompliant' | 'unknown' | null;
  require_mfa: boolean;
  session_ttl_seconds: number;
  conditions: PolicyConditions;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface ChangeRequest {
  id: string;
  title: string;
  description: string;
  resource_type: 'application' | 'device' | 'identity' | 'policy' | 'configuration';
  resource_id: string | null;
  external_change_id: string | null;
  evidence_sha256: string | null;
  proposed_change: JsonObject;
  rollback_plan: JsonValue;
  status: 'draft' | 'submitted' | 'approved' | 'rejected' | 'applied' | 'rolled_back';
  requested_by: string;
  approved_by: string | null;
  approval_comment: string | null;
  implementation_start: string | null;
  implementation_end: string | null;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface AuthSession {
  id: string;
  identity_id: string;
  auth_epoch: number;
  roles: string[];
  authentication_methods: string[];
  authenticated_at: string;
  mfa_authenticated_at: string | null;
  admin_device_id: string | null;
  expires_at: string;
  revoked_at: string | null;
}

export interface DeviceTunnelCredential {
  device_id: string;
  certificate_thumbprint_sha256: string;
  public_key_spki_sha256: string | null;
  status: 'active' | 'revoked' | 'replaced';
  not_before: string;
  not_after: string;
  revoked_at: string | null;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface DeviceCertificateGeneration {
  certificate_serial: string;
  device_id: string;
  certificate_thumbprint_sha256: string | null;
  public_key_spki_sha256: string | null;
  status: 'active' | 'revoked' | 'replaced';
  not_before: string;
  not_after: string;
  revoked_at: string | null;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface DevicePostureReport {
  id: string;
  device_id: string;
  generation: number;
  nonce_sha256: string;
  certificate_thumbprint_sha256: string;
  observed_at: string;
  received_at: string;
  compared_to_report_id: string | null;
  report_sha256: string;
  measurements: JsonObject;
  assessment: 'healthy' | 'review' | 'quarantine';
  auto_quarantined: boolean;
  correlation_id: string;
  created_at: string;
}

export interface DevicePostureFinding {
  id: string;
  report_id: string;
  device_id: string;
  code: string;
  severity: 'info' | 'warning' | 'high' | 'critical';
  disposition: 'review' | 'auto_quarantine';
  field: string;
  previous_value: JsonValue;
  current_value: JsonValue;
  title: string;
  guidance: string;
  re_enrollment_required: boolean;
  status: 'open' | 'acknowledged';
  acknowledged_at: string | null;
  acknowledged_by: string | null;
  acknowledgement_note: string | null;
  version: number;
  created_at: string;
}

export interface TunnelAssertionRecord {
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
  redeemed_at: string | null;
  redeemed_by_service_token_id: string | null;
  created_at: string;
}

export interface TunnelSessionTransportMetadata {
  protocol: 'strongswan-ikev2';
  ike_sa_id: string | null;
  child_sa_id: string | null;
  ike_spi_i: string | null;
  ike_spi_r: string | null;
  xfrm_interface_id: number | null;
  xfrm_interface_name: string | null;
  negotiated_proposal: string | null;
  security_profile_id: string;
  pqc: {
    profile: 'classical' | 'hybrid-pqc';
    additional_key_exchange: string | null;
    downgrade_rejected: boolean;
  };
}

export interface TunnelSession {
  deployment_change_id?: string | null;
  id: string;
  assertion_id: string;
  identity_id: string;
  user_auth_epoch: number;
  auth_session_id: string;
  device_id: string;
  application_id: string;
  certificate_thumbprint_sha256: string;
  tunnel_instance_id: string;
  tunnel_ip: string;
  gateway_id: string;
  gateway_service_token_id: string;
  authentication_methods: string[];
  mfa_authenticated_at: string;
  policy_generation: number;
  source_zone: string;
  status: 'active' | 'terminated' | 'expired';
  started_at: string;
  authorization_expires_at: string;
  lease_expires_at: string;
  last_heartbeat_at: string;
  ended_at: string | null;
  termination_reason: string | null;
  transport?: TunnelSessionTransportMetadata;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface TunnelRevocationEvent {
  sequence: number;
  session_id: string;
  gateway_id: string;
  tunnel_ip: string;
  reason: string;
  occurred_at: string;
}

export interface GatewayPolicyTuple {
  sourceIp: string;
  destinationIp: string;
  protocol: 'tcp' | 'udp';
  destinationPort: number;
}

export interface GatewayPolicyEnvelope {
  algorithm: 'Ed25519';
  format: 'secure-transmission.gateway-policy.v1';
  keyId: string;
  payload: string;
  signature: string;
}

export interface SignatureInfo {
  algorithm: 'Ed25519' | 'ML-DSA-65' | 'Ed25519+ML-DSA-65' | 'external';
  keyId: string;
  digestSha256: string;
  /**
   * Secure Transmission canonical signature bytes as unpadded base64url.
   */
  value?: string;
  /**
   * HexDNS desired-state signing metadata currently emits Ed25519 bytes here
   * as padded standard Base64. Verification still uses the locally pinned
   * public key for keyId; this embedded form is accepted only as alternate
   * wire compatibility.
   */
  signature?: string;
  /**
   * Optional producer metadata retained for audit/contract compatibility.
   * Consumers must not trust this embedded key in place of pinned trust roots.
   */
  publicKey?: string;
  issuedAt?: string;
  signedAt?: string;
}

export interface IntegrationEventRecord {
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
  signature: SignatureInfo;
  data: JsonObject;
  receivedAt: string;
}

export interface IntegrationSnapshotRecord {
  source: string;
  schemaVersion: number;
  sourceGeneration: number;
  observedAt: string;
  validUntil: string | null;
  payloadDigestSha256: string;
  signature: SignatureInfo;
  data: JsonObject;
  projectionScope: JsonObject | null;
  updatedAt: string;
}

export interface IntegrationSourceStatus {
  source: string;
  status: 'unknown' | 'healthy' | 'degraded' | 'blocked_external';
  highWaterGeneration: number;
  lastEventId: string | null;
  lastEventAt: string | null;
  lastSnapshotGeneration: number | null;
  lastSnapshotAt: string | null;
  deadLetterCount: number;
  lastErrorCode: string | null;
  updatedAt: string | null;
}

export interface IntegrationWebhookSubscription {
  id: string;
  source: string;
  url: string;
  eventTypes: string[];
  status: 'draft' | 'active' | 'disabled';
  signingKeyId: string;
  mtlsIdentity: string;
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface ExternalApplicationProjection {
  applicationId: string;
  source: string;
  generation: number;
  name: string;
  fqdn: string;
  vip: string;
  listenerProtocol: 'tcp';
  listenerPort: number;
  state: 'pending' | 'active' | 'suspended' | 'retired';
  certificateFingerprint: string | null;
  proxyIdentity: string | null;
  updatedAt: string;
}

export interface ApplicationAccessBinding {
  id: string;
  applicationId: string;
  displayName: string;
  launchUri: string;
  fqdn: string;
  vip: string;
  protocol: 'tcp';
  port: number;
  policyGeneration: number;
  firewallGeneration: number;
  state: 'available' | 'unavailable';
  unavailableReason: string | null;
  supportCode: string;
}

export interface GatewayPolicySnapshotRecord {
  id: string;
  gateway_id: string;
  generation: number;
  tuple_sha256: string;
  tuple_count: number;
  issued_at: string;
  expires_at: string;
  signing_key_id: string;
  envelope: GatewayPolicyEnvelope;
  created_by_service_token_id: string;
  created_at: string;
}

export interface GatewayRuntimeState {
  gateway_id: string;
  desired_state: 'active' | 'draining' | 'disabled';
  reported_state: 'unknown' | 'ready' | 'degraded' | 'unavailable';
  reported_accepting_new_sessions: boolean;
  active_sessions: number;
  maximum_sessions: number;
  policy_generation: number;
  policy_epoch: number;
  firewall_generation: number;
  service_token_id: string | null;
  last_heartbeat_at: string | null;
  lease_expires_at: string | null;
  heartbeat_sequence: number;
  control_version: number;
  updated_at: string;
}

export interface ServiceTokenRecord {
  id: string;
  name: string;
  roles: string[];
  permissions: string[];
  gateway_id: string | null;
  mtls_certificate_thumbprint_sha256: string | null;
  expires_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  created_by: string | null;
  created_at: string;
}

export interface Principal {
  auth_type: 'session' | 'service';
  id: string;
  subject: string;
  roles: string[];
  permissions: string[];
  session_id?: string;
  auth_epoch?: number;
  authentication_methods?: string[];
  authenticated_at?: string;
  mfa_authenticated_at?: string | null;
  admin_device_id?: string | null;
  gateway_id?: string | null;
  mtls_certificate_thumbprint_sha256?: string | null;
  service_token_expires_at?: string;
}

export interface AuditInput {
  request_id?: string;
  actor_type: 'identity' | 'service' | 'system' | 'anonymous';
  actor_id: string;
  action: string;
  resource_type: string;
  resource_id?: string;
  result: 'success' | 'failure' | 'denied';
  source_ip?: string;
  details?: JsonObject;
  occurred_at?: string;
}

export interface AuditEvent extends Required<Pick<AuditInput, 'actor_type' | 'actor_id' | 'action' | 'resource_type' | 'result'>> {
  sequence: number;
  id: string;
  occurred_at: string;
  request_id: string | null;
  resource_id: string | null;
  source_ip: string | null;
  details: JsonObject;
  previous_hash: string;
  event_hash: string;
}

export interface ConfigurationArtifact {
  id: string;
  application_id: string;
  generation: number;
  artifact_type: 'application_bundle';
  content: JsonObject;
  sha256: string;
  signature: string;
  signature_algorithm: 'Ed25519' | 'SignedEnvelopeV2';
  signing_key_id: string;
  generated_by_type: 'identity' | 'service';
  generated_by: string;
  created_at: string;
}

export interface IdentityMfa {
  identity_id: string;
  encrypted_secret: string;
  confirmed_at: string | null;
  last_used_step: number | null;
}

export interface DemoDeviceActivationCode {
  id: string;
  device_id: string;
  approved_source_ip: string;
  expires_at: string;
  redeemed_at: string | null;
  client_commissioning_redeemed_at: string | null;
  revoked_at: string | null;
  created_by: string;
  created_at: string;
}

export interface DemoOnboardingSession {
  id: string;
  activation_code_id: string;
  device_id: string;
  identity_id: string | null;
  source_ip: string;
  state: 'activated' | 'signup_mfa_pending' | 'authenticated' | 'completed';
  expires_at: string;
  created_at: string;
  updated_at: string;
}

export interface DemoClientPackage {
  device_id: string;
  release_id: string | null;
  binding_sha256: string | null;
  uninstall_credential_version: number | null;
  filename: string;
  relative_path: string;
  sha256: string;
  size_bytes: number;
  registered_by: string;
  registered_at: string;
}

export interface DeviceUninstallCredential {
  device_id: string;
  verifier_format: 'pbkdf2-sha256.v1';
  verifier_iterations: number;
  verifier_salt_base64url: string;
  verifier_base64url: string;
  version: number;
  generated_by: string;
  created_at: string;
  updated_at: string;
}

export interface DemoDeviceInstallationRelease {
  id: string;
  device_id: string;
  binding_sha256: string;
  uninstall_credential_version: number;
  bootstrap_expires_at: string;
  generated_by: string;
  created_at: string;
}

export interface DemoGenericClientPackage {
  filename: string;
  relative_path: string;
  sha256: string;
  size_bytes: number;
  registered_by: string;
  registered_at: string;
}

export interface DemoOidcAuthorizationCode {
  id: string;
  provider_session_id: string;
  identity_id: string;
  device_id: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  nonce: string;
  mfa_authenticated_at: string;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

export interface DemoOidcAccessToken {
  provider_session_id: string;
  client_session_id: string | null;
  identity_id: string;
  device_id: string;
  client_id: string;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
}

export interface DemoPortalLaunchToken {
  id: string;
  device_id: string;
  return_uri: string;
  expires_at: string;
  redeemed_at: string | null;
  created_at: string;
}

export interface PqcCapabilityEvidence {
  id: string;
  artifact_sha256: string;
  artifact_name: string;
  base_key_exchange: 'X25519';
  additional_key_exchange: 'ML-KEM-768';
  traffic_cipher: 'AES-256-GCM';
  rekey_verified: true;
  downgrade_rejection_verified: true;
  verifier_name: string;
  verifier_key_id: string;
  verified_at: string;
  valid_until: string;
  evidence: JsonObject;
  imported_at: string;
}
