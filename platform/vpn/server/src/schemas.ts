import { Type, type Static, type TProperties } from '@sinclair/typebox';

const StrictObject = <T extends TProperties>(properties: T) => Type.Object(properties, { additionalProperties: false });
const Nullable = <T extends Parameters<typeof Type.Union>[0][number]>(schema: T) => Type.Union([schema, Type.Null()]);

export const UuidSchema = Type.String({ pattern: '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$' });
export const TimestampSchema = Type.String({ format: 'date-time' });
const GatewayIdSchema = Type.String({ minLength: 3, maxLength: 100, pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]+$' });
// JSON has already been parsed before validation. Using a primitive union here lets
// Ajv's coercion mutate values while it probes union branches (for example, false
// becomes the string "false"). Type.Any preserves the parsed JSON value while the
// record still enforces top-level key and property-count limits.
export const JsonObjectSchema = Type.Record(Type.String({ minLength: 1, maxLength: 100 }), Type.Any(), { maxProperties: 100 });

export const IdParamsSchema = StrictObject({ id: UuidSchema });
export type IdParams = Static<typeof IdParamsSchema>;

export const PageQuerySchema = StrictObject({
  page: Type.Optional(Type.Integer({ minimum: 1, default: 1 })),
  page_size: Type.Optional(Type.Integer({ minimum: 1, maximum: 100, default: 25 })),
  search: Type.Optional(Type.String({ minLength: 1, maxLength: 100 })),
  status: Type.Optional(Type.String({ minLength: 1, maxLength: 30 })),
});
export type PageQuery = Static<typeof PageQuerySchema>;

export const LoginBodySchema = StrictObject({
  username: Type.String({ minLength: 1, maxLength: 128 }),
  password: Type.String({ minLength: 1, maxLength: 256 }),
  mfa_code: Type.Optional(Type.String({ pattern: '^\\d{6}$' })),
});
export type LoginBody = Static<typeof LoginBodySchema>;

const CompactJwtSchema = Type.String({
  minLength: 128,
  maxLength: 32_768,
  pattern: '^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$',
});
export const OidcSessionExchangeBodySchema = StrictObject({
  access_token: CompactJwtSchema,
  id_token: CompactJwtSchema,
});
export type OidcSessionExchangeBody = Static<typeof OidcSessionExchangeBodySchema>;

export const MfaCodeBodySchema = StrictObject({ mfa_code: Type.String({ pattern: '^\\d{6}$' }) });
export type MfaCodeBody = Static<typeof MfaCodeBodySchema>;

const IdentityFields = {
  username: Type.String({ minLength: 1, maxLength: 128, pattern: '^[A-Za-z0-9._@-]+$' }),
  display_name: Type.String({ minLength: 1, maxLength: 200 }),
  kind: Type.Union([Type.Literal('user'), Type.Literal('service')]),
  status: Type.Union([Type.Literal('active'), Type.Literal('disabled'), Type.Literal('locked')]),
  groups: Type.Array(Type.String({ minLength: 1, maxLength: 100 }), { maxItems: 100, uniqueItems: true }),
  roles: Type.Array(Type.String({ minLength: 1, maxLength: 50 }), { maxItems: 20, uniqueItems: true }),
  attributes: JsonObjectSchema,
};
export const CreateIdentityBodySchema = StrictObject({
  ...IdentityFields,
  password: Type.Optional(Type.String({ minLength: 15, maxLength: 256 })),
  provision_totp: Type.Optional(Type.Boolean()),
});
export type CreateIdentityBody = Static<typeof CreateIdentityBodySchema>;
export const UpdateIdentityBodySchema = StrictObject({
  expected_version: Type.Integer({ minimum: 1 }),
  username: Type.Optional(IdentityFields.username), display_name: Type.Optional(IdentityFields.display_name),
  kind: Type.Optional(IdentityFields.kind), status: Type.Optional(IdentityFields.status), groups: Type.Optional(IdentityFields.groups),
  roles: Type.Optional(IdentityFields.roles), attributes: Type.Optional(IdentityFields.attributes),
  password: Type.Optional(Type.String({ minLength: 15, maxLength: 256 })),
});
export type UpdateIdentityBody = Static<typeof UpdateIdentityBodySchema>;

const DeviceFields = {
  external_id: Type.String({ minLength: 1, maxLength: 128 }),
  hostname: Type.String({ minLength: 1, maxLength: 253 }),
  serial_number: Nullable(Type.String({ minLength: 1, maxLength: 128 })),
  owner_identity_id: Nullable(UuidSchema),
  device_group: Type.String({ minLength: 1, maxLength: 100 }),
  certificate_serial: Type.String({ minLength: 1, maxLength: 128, pattern: '^[A-Fa-f0-9:-]+$' }),
  certificate_status: Type.Union([Type.Literal('valid'), Type.Literal('revoked')]),
  certificate_not_before: TimestampSchema,
  certificate_not_after: TimestampSchema,
  certificate_revoked_at: Nullable(TimestampSchema),
  posture_state: Type.Union([Type.Literal('compliant'), Type.Literal('noncompliant'), Type.Literal('unknown')]),
  status: Type.Union([Type.Literal('active'), Type.Literal('revoked'), Type.Literal('lost'), Type.Literal('quarantined'), Type.Literal('retired')]),
  attributes: JsonObjectSchema,
  last_seen_at: Nullable(TimestampSchema),
};
export const CreateDeviceBodySchema = StrictObject(DeviceFields);
export type CreateDeviceBody = Static<typeof CreateDeviceBodySchema>;
export const UpdateDeviceBodySchema = StrictObject({
  expected_version: Type.Integer({ minimum: 1 }),
  external_id: Type.Optional(DeviceFields.external_id), hostname: Type.Optional(DeviceFields.hostname), serial_number: Type.Optional(DeviceFields.serial_number),
  owner_identity_id: Type.Optional(DeviceFields.owner_identity_id), device_group: Type.Optional(DeviceFields.device_group), certificate_serial: Type.Optional(DeviceFields.certificate_serial),
  certificate_status: Type.Optional(DeviceFields.certificate_status), certificate_not_before: Type.Optional(DeviceFields.certificate_not_before),
  certificate_not_after: Type.Optional(DeviceFields.certificate_not_after), certificate_revoked_at: Type.Optional(DeviceFields.certificate_revoked_at),
  posture_state: Type.Optional(DeviceFields.posture_state), status: Type.Optional(DeviceFields.status), attributes: Type.Optional(DeviceFields.attributes),
  last_seen_at: Type.Optional(DeviceFields.last_seen_at),
});
export type UpdateDeviceBody = Static<typeof UpdateDeviceBodySchema>;

export const RevokeDeviceBodySchema = StrictObject({
  expected_version: Type.Integer({ minimum: 1 }),
  reason: Type.String({ minLength: 3, maxLength: 64, pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$' }),
});
export type RevokeDeviceBody = Static<typeof RevokeDeviceBodySchema>;

const Sha256Schema = Type.String({ pattern: '^[a-f0-9]{64}$' });
const NullableSha256Schema = Nullable(Sha256Schema);
const CommonDevicePostureMeasurements = {
    installation_binding_sha256: Sha256Schema,
    hardware_identity_hmac_sha256: NullableSha256Schema,
    tpm_present: Type.Boolean(),
    tpm_ek_public_sha256: NullableSha256Schema,
    secure_boot_enabled: Type.Boolean(),
    client: StrictObject({
      version: Type.String({ minLength: 1, maxLength: 64, pattern: '^[A-Za-z0-9.+_-]+$' }),
      executable_sha256: Sha256Schema,
    }),
    protected_dns: StrictObject({
      enforced: Type.Boolean(),
      policy_sha256: Sha256Schema,
    }),
    network_identity_hmac_sha256: NullableSha256Schema,
};
const PostureOperatingSystem = (family: 'windows' | 'linux' | 'macos') => StrictObject({
  family: Type.Literal(family),
  version: Type.String({ minLength: 1, maxLength: 64, pattern: '^[A-Za-z0-9._ -]+$' }),
  build: Type.String({ minLength: 1, maxLength: 64, pattern: '^[A-Za-z0-9._-]+$' }),
  architecture: Type.Union([Type.Literal('x64'), Type.Literal('arm64')]),
});
const TrafficProtection = (engine: 'nftables' | 'pf') => StrictObject({
  engine: Type.Literal(engine), enforced: Type.Boolean(), policy_sha256: Sha256Schema,
});
export const DevicePostureMeasurementsSchema = Type.Union([
  StrictObject({ ...CommonDevicePostureMeasurements, os: PostureOperatingSystem('windows'),
    wfp: StrictObject({ enforced: Type.Boolean(), policy_sha256: Sha256Schema }) }),
  StrictObject({ ...CommonDevicePostureMeasurements, os: PostureOperatingSystem('linux'),
    traffic_protection: TrafficProtection('nftables') }),
  StrictObject({ ...CommonDevicePostureMeasurements, os: PostureOperatingSystem('macos'),
    traffic_protection: TrafficProtection('pf') }),
]);
export const DevicePostureCheckInBodySchema = StrictObject({
  device_id: UuidSchema,
  generation: Type.Integer({ minimum: 1, maximum: Number.MAX_SAFE_INTEGER }),
  nonce: Type.String({ minLength: 43, maxLength: 43, pattern: '^[A-Za-z0-9_-]{43}$' }),
  observed_at: TimestampSchema,
  certificate_thumbprint_sha256: Sha256Schema,
  measurements: DevicePostureMeasurementsSchema,
});
export type DevicePostureCheckInBody = Static<typeof DevicePostureCheckInBodySchema>;

export const DevicePostureFindingParamsSchema = StrictObject({
  id: UuidSchema,
  finding_id: UuidSchema,
});
export type DevicePostureFindingParams = Static<typeof DevicePostureFindingParamsSchema>;

export const AcknowledgeDevicePostureFindingBodySchema = StrictObject({
  expected_version: Type.Integer({ minimum: 1 }),
  note: Type.String({ minLength: 3, maxLength: 500, pattern: '^[^\\u0000-\\u001F\\u007F]+$' }),
});
export type AcknowledgeDevicePostureFindingBody = Static<typeof AcknowledgeDevicePostureFindingBodySchema>;

export const BackendTargetSchema = StrictObject({
  name: Type.String({ minLength: 1, maxLength: 100 }),
  host: Type.String({ minLength: 1, maxLength: 253, pattern: '^[A-Za-z0-9._:-]+$' }),
  port: Type.Integer({ minimum: 1, maximum: 65535 }),
  protocol: Type.Union([Type.Literal('http'), Type.Literal('https')]),
  health_check_path: Type.Optional(Type.String({ minLength: 1, maxLength: 500, pattern: '^/[^\\u0000-\\u001F\\u007F]*$' })),
});
const ApplicationFields = {
  name: Type.String({ minLength: 1, maxLength: 200 }),
  fqdn: Type.String({ minLength: 4, maxLength: 253, pattern: '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$' }),
  business_owner: Type.String({ minLength: 1, maxLength: 200 }),
  technical_owner: Type.String({ minLength: 1, maxLength: 200 }),
  criticality: Type.Union([Type.Literal('low'), Type.Literal('medium'), Type.Literal('high'), Type.Literal('critical')]),
  status: Type.Union([Type.Literal('draft'), Type.Literal('security_review'), Type.Literal('network_review'), Type.Literal('approved'), Type.Literal('published'), Type.Literal('suspended'), Type.Literal('retired')]),
  vip_address: Nullable(Type.String({ format: 'ipv4', maxLength: 15 })),
  listener_protocol: Type.Literal('tcp'),
  listener_port: Type.Integer({ minimum: 1, maximum: 65535 }),
  backends: Type.Array(BackendTargetSchema, { maxItems: 50 }),
  tls_mode: Type.Union([Type.Literal('edge_tls'), Type.Literal('reencrypt'), Type.Literal('mtls')]),
  certificate_profile: Type.String({ minLength: 1, maxLength: 100 }),
  logging_profile: Type.Union([Type.Literal('minimal'), Type.Literal('standard'), Type.Literal('full')]),
  metadata: JsonObjectSchema,
};
export const CreateApplicationBodySchema = StrictObject({
  id: Type.Optional(Type.String({
    pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
  })),
  ...ApplicationFields,
  // Existing callers remain safe while every persisted/read resource receives
  // an explicit listener manifest.
  listener_protocol: Type.Optional(Type.Literal('tcp', { default: 'tcp' })),
  listener_port: Type.Optional(Type.Integer({ minimum: 1, maximum: 65535, default: 443 })),
});
export type CreateApplicationBody = Static<typeof CreateApplicationBodySchema>;
export const UpdateApplicationBodySchema = StrictObject({
  approved_deployment_generation: Type.Optional(Type.Union([
    Type.Integer({ minimum: 1, maximum: Number.MAX_SAFE_INTEGER }), Type.Null(),
  ])),
  expected_version: Type.Integer({ minimum: 1 }), name: Type.Optional(ApplicationFields.name), fqdn: Type.Optional(ApplicationFields.fqdn),
  change_request_id: Type.Optional(UuidSchema),
  business_owner: Type.Optional(ApplicationFields.business_owner), technical_owner: Type.Optional(ApplicationFields.technical_owner),
  criticality: Type.Optional(ApplicationFields.criticality), status: Type.Optional(ApplicationFields.status), vip_address: Type.Optional(ApplicationFields.vip_address),
  listener_protocol: Type.Optional(ApplicationFields.listener_protocol), listener_port: Type.Optional(ApplicationFields.listener_port),
  backends: Type.Optional(ApplicationFields.backends), tls_mode: Type.Optional(ApplicationFields.tls_mode), certificate_profile: Type.Optional(ApplicationFields.certificate_profile),
  logging_profile: Type.Optional(ApplicationFields.logging_profile), metadata: Type.Optional(ApplicationFields.metadata),
});
export type UpdateApplicationBody = Static<typeof UpdateApplicationBodySchema>;

const PolicyFields = {
  application_id: UuidSchema,
  name: Type.String({ minLength: 1, maxLength: 150 }),
  description: Type.String({ maxLength: 1000 }),
  effect: Type.Union([Type.Literal('allow'), Type.Literal('deny')]),
  priority: Type.Integer({ minimum: 0, maximum: 10000 }),
  enabled: Type.Boolean(),
  principal_mode: Type.Union([
    Type.Literal('ANY_AUTHENTICATED_ON_DEVICE'),
    Type.Literal('SELECTED_IDENTITIES'),
    Type.Literal('SELECTED_GROUPS'),
    Type.Literal('SELECTED_IDENTITIES_OR_GROUPS'),
  ]),
  allowed_identity_ids: Type.Array(UuidSchema, { maxItems: 500, uniqueItems: true }),
  allowed_user_groups: Type.Array(Type.String({ minLength: 1, maxLength: 100 }), { maxItems: 200, uniqueItems: true }),
  allowed_device_ids: Type.Array(UuidSchema, { maxItems: 500, uniqueItems: true }),
  allowed_device_groups: Type.Array(Type.String({ minLength: 1, maxLength: 100 }), { maxItems: 200, uniqueItems: true }),
  allowed_source_zones: Type.Array(Type.String({ minLength: 1, maxLength: 100 }), { maxItems: 100, uniqueItems: true }),
  required_posture: Nullable(Type.Union([Type.Literal('compliant'), Type.Literal('noncompliant'), Type.Literal('unknown')])),
  require_mfa: Type.Boolean(),
  session_ttl_seconds: Type.Integer({ minimum: 60, maximum: 86400 }),
  conditions: StrictObject({
    not_before: Type.Optional(TimestampSchema), not_after: Type.Optional(TimestampSchema),
    days_of_week_utc: Type.Optional(Type.Array(Type.Integer({ minimum: 0, maximum: 6 }), { maxItems: 7, uniqueItems: true })),
  }),
};
export const CreatePolicyBodySchema = StrictObject({
  ...PolicyFields,
  // Transitional compatibility: the route derives a mode only for legacy
  // requests with one unambiguous selector kind. New clients should send both.
  principal_mode: Type.Optional(PolicyFields.principal_mode),
  allowed_device_ids: Type.Optional(PolicyFields.allowed_device_ids),
  change_request_id: Type.Optional(UuidSchema),
});
export type CreatePolicyBody = Static<typeof CreatePolicyBodySchema>;
export const UpdatePolicyBodySchema = StrictObject({
  expected_version: Type.Integer({ minimum: 1 }), change_request_id: Type.Optional(UuidSchema),
  application_id: Type.Optional(PolicyFields.application_id), name: Type.Optional(PolicyFields.name),
  description: Type.Optional(PolicyFields.description), effect: Type.Optional(PolicyFields.effect), priority: Type.Optional(PolicyFields.priority),
  enabled: Type.Optional(PolicyFields.enabled), principal_mode: Type.Optional(PolicyFields.principal_mode),
  allowed_identity_ids: Type.Optional(PolicyFields.allowed_identity_ids),
  allowed_user_groups: Type.Optional(PolicyFields.allowed_user_groups), allowed_device_ids: Type.Optional(PolicyFields.allowed_device_ids),
  allowed_device_groups: Type.Optional(PolicyFields.allowed_device_groups),
  allowed_source_zones: Type.Optional(PolicyFields.allowed_source_zones), required_posture: Type.Optional(PolicyFields.required_posture),
  require_mfa: Type.Optional(PolicyFields.require_mfa), session_ttl_seconds: Type.Optional(PolicyFields.session_ttl_seconds), conditions: Type.Optional(PolicyFields.conditions),
});
export type UpdatePolicyBody = Static<typeof UpdatePolicyBodySchema>;

export const PolicyListQuerySchema = StrictObject({
  page: Type.Optional(Type.Integer({ minimum: 1, default: 1 })), page_size: Type.Optional(Type.Integer({ minimum: 1, maximum: 100, default: 25 })),
  search: Type.Optional(Type.String({ minLength: 1, maxLength: 100 })), status: Type.Optional(Type.Union([Type.Literal('enabled'), Type.Literal('disabled')])),
  application_id: Type.Optional(UuidSchema),
});
export type PolicyListQuery = Static<typeof PolicyListQuerySchema>;

export const CreateChangeRequestBodySchema = StrictObject({
  title: Type.String({ minLength: 1, maxLength: 200 }), description: Type.String({ minLength: 1, maxLength: 5000 }),
  resource_type: Type.Union([Type.Literal('application'), Type.Literal('device'), Type.Literal('identity'), Type.Literal('policy'), Type.Literal('configuration')]),
  resource_id: Nullable(UuidSchema),
  external_change_id: Type.String({ minLength: 3, maxLength: 100, pattern: '^[A-Za-z0-9][A-Za-z0-9._:/-]{2,99}$' }),
  evidence_sha256: Type.String({ pattern: '^[a-fA-F0-9]{64}$' }),
  proposed_change: JsonObjectSchema,
  rollback_plan: Type.Union([JsonObjectSchema, Type.Array(JsonObjectSchema, { maxItems: 100 })]),
  implementation_start: TimestampSchema, implementation_end: TimestampSchema,
});
export type CreateChangeRequestBody = Static<typeof CreateChangeRequestBodySchema>;
export const TransitionChangeRequestBodySchema = StrictObject({
  status: Type.Union([Type.Literal('submitted'), Type.Literal('approved'), Type.Literal('rejected')]),
  expected_version: Type.Integer({ minimum: 1 }), approval_comment: Type.Optional(Type.String({ minLength: 1, maxLength: 2000 })),
});
export type TransitionChangeRequestBody = Static<typeof TransitionChangeRequestBodySchema>;

export const PolicyDecisionBodySchema = StrictObject({
  identity_id: UuidSchema, device_id: UuidSchema,
  application_fqdn: ApplicationFields.fqdn,
  source_zone: Type.String({ minLength: 1, maxLength: 100 }),
  posture_state: DeviceFields.posture_state,
  certificate_serial: DeviceFields.certificate_serial,
  mfa: Type.Boolean(),
  tunnel_id: Type.Optional(Type.String({ minLength: 1, maxLength: 128, pattern: '^[A-Za-z0-9._:-]+$' })),
});
export type PolicyDecisionBody = Static<typeof PolicyDecisionBodySchema>;

const Sha256ThumbprintSchema = Type.String({
  pattern: '^(?:[A-Fa-f0-9]{64}|(?:[A-Fa-f0-9]{2}:){31}[A-Fa-f0-9]{2})$',
});

export const Sha256HexSchema = Type.String({ pattern: '^[A-Fa-f0-9]{64}$' });

const IntegrationSourceSchema = Type.String({
  minLength: 3,
  maxLength: 64,
  pattern: '^[a-z][a-z0-9_-]{2,63}$',
});

const IntegrationTypeSchema = Type.String({
  minLength: 3,
  maxLength: 100,
  pattern: '^[a-z][a-z0-9_.:-]{2,99}$',
});

export const SignatureInfoSchema = StrictObject({
  algorithm: Type.Union([
    Type.Literal('Ed25519'),
    Type.Literal('ML-DSA-65'),
    Type.Literal('Ed25519+ML-DSA-65'),
    Type.Literal('external'),
  ]),
  keyId: Type.String({ minLength: 3, maxLength: 128, pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$' }),
  digestSha256: Sha256HexSchema,
  value: Type.Optional(Type.String({ minLength: 64, maxLength: 8192, pattern: '^[A-Za-z0-9_-]+$' })),
  signature: Type.Optional(Type.String({ minLength: 88, maxLength: 88, pattern: '^[A-Za-z0-9+/]{86}==$' })),
  publicKey: Type.Optional(Type.String({ minLength: 44, maxLength: 44, pattern: '^[A-Za-z0-9+/]{43}=$' })),
  issuedAt: Type.Optional(TimestampSchema),
  signedAt: Type.Optional(TimestampSchema),
});
export type SignatureInfoBody = Static<typeof SignatureInfoSchema>;

export const IntegrationEventBodySchema = StrictObject({
  eventId: UuidSchema,
  source: IntegrationSourceSchema,
  type: IntegrationTypeSchema,
  schemaVersion: Type.Integer({ minimum: 1, maximum: 100 }),
  aggregateId: Type.String({ minLength: 1, maxLength: 200, pattern: '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$' }),
  aggregateVersion: Type.Integer({ minimum: 0, maximum: 9_007_199_254_740_991 }),
  generation: Type.Integer({ minimum: 0, maximum: 9_007_199_254_740_991 }),
  correlationId: Type.String({ minLength: 3, maxLength: 128, pattern: '^[A-Za-z0-9][A-Za-z0-9._:/-]{2,127}$' }),
  changeId: Type.Optional(Nullable(Type.String({ minLength: 3, maxLength: 128, pattern: '^[A-Za-z0-9][A-Za-z0-9._:/-]{2,127}$' }))),
  eventAt: TimestampSchema,
  validFrom: TimestampSchema,
  validUntil: Type.Optional(Nullable(TimestampSchema)),
  payloadDigestSha256: Sha256HexSchema,
  signature: SignatureInfoSchema,
  data: JsonObjectSchema,
});
export type IntegrationEventBody = Static<typeof IntegrationEventBodySchema>;

export const IntegrationSnapshotBodySchema = StrictObject({
  source: IntegrationSourceSchema,
  schemaVersion: Type.Integer({ minimum: 1, maximum: 100 }),
  sourceGeneration: Type.Integer({ minimum: 0, maximum: 9_007_199_254_740_991 }),
  observedAt: TimestampSchema,
  validUntil: Type.Optional(Nullable(TimestampSchema)),
  payloadDigestSha256: Sha256HexSchema,
  signature: SignatureInfoSchema,
  data: JsonObjectSchema,
});
export type IntegrationSnapshotBody = Static<typeof IntegrationSnapshotBodySchema>;

export const IntegrationSourceParamsSchema = StrictObject({
  source: IntegrationSourceSchema,
});
export type IntegrationSourceParams = Static<typeof IntegrationSourceParamsSchema>;

export const IntegrationWebhookSubscriptionBodySchema = StrictObject({
  source: IntegrationSourceSchema,
  url: Type.String({ minLength: 12, maxLength: 2048, pattern: '^https://[^\\u0000-\\u001F\\u007F]+$' }),
  eventTypes: Type.Array(IntegrationTypeSchema, { minItems: 1, maxItems: 100, uniqueItems: true }),
  signingKeyId: Type.String({ minLength: 3, maxLength: 128, pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$' }),
  mtlsIdentity: Type.String({ minLength: 3, maxLength: 253, pattern: '^[A-Za-z0-9][A-Za-z0-9._:@/-]{2,252}$' }),
});
export type IntegrationWebhookSubscriptionBody = Static<typeof IntegrationWebhookSubscriptionBodySchema>;

export const IntegrationWebhookSubscriptionUpdateBodySchema = StrictObject({
  expectedVersion: Type.Integer({ minimum: 1 }),
  status: Type.Optional(Type.Union([Type.Literal('draft'), Type.Literal('active'), Type.Literal('disabled')])),
  url: Type.Optional(Type.String({ minLength: 12, maxLength: 2048, pattern: '^https://[^\\u0000-\\u001F\\u007F]+$' })),
  eventTypes: Type.Optional(Type.Array(IntegrationTypeSchema, { minItems: 1, maxItems: 100, uniqueItems: true })),
  signingKeyId: Type.Optional(Type.String({ minLength: 3, maxLength: 128, pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$' })),
  mtlsIdentity: Type.Optional(Type.String({ minLength: 3, maxLength: 253, pattern: '^[A-Za-z0-9][A-Za-z0-9._:@/-]{2,252}$' })),
});
export type IntegrationWebhookSubscriptionUpdateBody = Static<typeof IntegrationWebhookSubscriptionUpdateBodySchema>;

export const ClientApplicationsQuerySchema = StrictObject({
  device_id: Type.Optional(UuidSchema),
});
export type ClientApplicationsQuery = Static<typeof ClientApplicationsQuerySchema>;

const Base64UrlDerSchema = Type.String({
  minLength: 2,
  maxLength: 87_382,
  pattern: '^[A-Za-z0-9_-]+$',
});

const AttestationMetadataSchema = Type.Record(
  Type.String({ minLength: 1, maxLength: 64, pattern: '^[^\\u0000-\\u001F\\u007F]+$' }),
  Type.String({ minLength: 1, maxLength: 512, pattern: '^[^\\u0000-\\u001F\\u007F]+$' }),
  { maxProperties: 16 },
);

const TpmAttestationSchema = StrictObject({
  format: Type.String({ minLength: 1, maxLength: 64, pattern: '^[^\\s\\u0000-\\u001F\\u007F]+$' }),
  statement: Base64UrlDerSchema,
  metadata: AttestationMetadataSchema,
});

export const DeviceCertificateEnrollmentBodySchema = StrictObject({
  device_id: UuidSchema,
  csr_der: Base64UrlDerSchema,
  attestation: Nullable(TpmAttestationSchema),
});
export type DeviceCertificateEnrollmentBody = Static<typeof DeviceCertificateEnrollmentBodySchema>;

export const DeviceCertificateRenewalBodySchema = StrictObject({
  device_id: UuidSchema,
  current_certificate_thumbprint_sha256: Sha256ThumbprintSchema,
  csr_der: Base64UrlDerSchema,
  attestation: Nullable(TpmAttestationSchema),
});
export type DeviceCertificateRenewalBody = Static<typeof DeviceCertificateRenewalBodySchema>;

export const DeviceCertificateRevocationBodySchema = StrictObject({
  device_id: UuidSchema,
  certificate_thumbprint_sha256: Sha256ThumbprintSchema,
  reason: Type.String({ minLength: 3, maxLength: 64, pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$' }),
});
export type DeviceCertificateRevocationBody = Static<typeof DeviceCertificateRevocationBodySchema>;

export const CreateServiceTokenBodySchema = StrictObject({
  name: Type.String({ minLength: 1, maxLength: 100, pattern: '^[A-Za-z0-9._-]+$' }),
  roles: Type.Array(Type.String({ minLength: 1, maxLength: 50 }), { maxItems: 20, uniqueItems: true }),
  permissions: Type.Optional(Type.Array(Type.String({ minLength: 1, maxLength: 100 }), { maxItems: 50, uniqueItems: true })),
  gateway_id: Type.Optional(GatewayIdSchema),
  mtls_certificate_thumbprint_sha256: Type.Optional(Sha256ThumbprintSchema),
  expires_at: TimestampSchema,
});
export type CreateServiceTokenBody = Static<typeof CreateServiceTokenBodySchema>;

export const MfaResetBodySchema = StrictObject({
  password: Type.String({ minLength: 1, maxLength: 256 }),
  mfa_code: Type.String({ pattern: '^\\d{6}$' }),
});
export type MfaResetBody = Static<typeof MfaResetBodySchema>;

const Base64UrlNonceSchema = Type.String({ minLength: 43, maxLength: 171, pattern: '^[A-Za-z0-9_-]+$' });

export const IssueTunnelAssertionBodySchema = StrictObject({
  application_id: UuidSchema,
  tunnel_instance_id: UuidSchema,
  client_nonce: Base64UrlNonceSchema,
  gateway_id: GatewayIdSchema,
});
export type IssueTunnelAssertionBody = Static<typeof IssueTunnelAssertionBodySchema>;

const StrongSwanIdentifierSchema = Type.String({
  minLength: 1,
  maxLength: 128,
  pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$',
});
const StrongSwanSpiSchema = Type.String({
  minLength: 16,
  maxLength: 16,
  pattern: '^[A-Fa-f0-9]{16}$',
});
const StrongSwanSecurityProfileSchema = Type.String({
  minLength: 3,
  maxLength: 100,
  pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$',
});
export const TunnelTransportMetadataSchema = StrictObject({
  protocol: Type.Literal('strongswan-ikev2'),
  ike_sa_id: Nullable(StrongSwanIdentifierSchema),
  child_sa_id: Nullable(StrongSwanIdentifierSchema),
  ike_spi_i: Nullable(StrongSwanSpiSchema),
  ike_spi_r: Nullable(StrongSwanSpiSchema),
  xfrm_interface_id: Nullable(Type.Integer({ minimum: 0, maximum: 4_294_967_295 })),
  xfrm_interface_name: Nullable(Type.String({ minLength: 1, maxLength: 15, pattern: '^[A-Za-z0-9_.:-]+$' })),
  negotiated_proposal: Nullable(Type.String({ minLength: 3, maxLength: 256, pattern: '^[A-Za-z0-9+_,.-]+$' })),
  security_profile_id: StrongSwanSecurityProfileSchema,
  pqc: StrictObject({
    profile: Type.Union([Type.Literal('classical'), Type.Literal('hybrid-pqc')]),
    additional_key_exchange: Nullable(Type.String({ minLength: 3, maxLength: 64, pattern: '^[A-Za-z0-9._:-]+$' })),
    downgrade_rejected: Type.Boolean(),
  }),
});
export type TunnelTransportMetadataBody = Static<typeof TunnelTransportMetadataSchema>;

export const RedeemTunnelAssertionBodySchema = StrictObject({
  assertion: Type.String({ minLength: 128, maxLength: 32 * 1024, pattern: '^[A-Za-z0-9_.-]+$' }),
  gateway_id: GatewayIdSchema,
  device_id: UuidSchema,
  application_id: UuidSchema,
  certificate_thumbprint_sha256: Sha256ThumbprintSchema,
  tunnel_instance_id: UuidSchema,
  client_nonce: Base64UrlNonceSchema,
  tunnel_ip: Type.String({ format: 'ipv4', maxLength: 15 }),
  transport: Type.Optional(TunnelTransportMetadataSchema),
});
export type RedeemTunnelAssertionBody = Static<typeof RedeemTunnelAssertionBodySchema>;

export const TunnelSessionGatewayTerminateBodySchema = StrictObject({
  reason: Type.Union([
    Type.Literal('client_disconnect'),
    Type.Literal('gateway_shutdown'),
    Type.Literal('transport_failure'),
    Type.Literal('gateway_policy_rejected'),
  ]),
});
export type TunnelSessionGatewayTerminateBody = Static<typeof TunnelSessionGatewayTerminateBodySchema>;

export const TunnelSessionAdminTerminateBodySchema = StrictObject({
  reason: Type.Optional(Type.String({ minLength: 1, maxLength: 64, pattern: '^[a-z][a-z0-9_]{0,63}$' })),
});
export type TunnelSessionAdminTerminateBody = Static<typeof TunnelSessionAdminTerminateBodySchema>;

export const TunnelRevocationQuerySchema = StrictObject({
  after_sequence: Type.Optional(Type.Integer({ minimum: 0, maximum: 9_007_199_254_740_991, default: 0 })),
  page_size: Type.Optional(Type.Integer({ minimum: 1, maximum: 1000, default: 250 })),
});
export type TunnelRevocationQueryBody = Static<typeof TunnelRevocationQuerySchema>;

export const TunnelRevocationPageSchema = StrictObject({
  items: Type.Array(StrictObject({
    sequence: Type.Integer({ minimum: 1, maximum: 9_007_199_254_740_991 }),
    session_id: UuidSchema,
    gateway_id: GatewayIdSchema,
    tunnel_ip: Type.String({ format: 'ipv4', maxLength: 15 }),
    reason: Type.String({ minLength: 1, maxLength: 64, pattern: '^[a-z][a-z0-9_]{0,63}$' }),
    occurred_at: TimestampSchema,
  }), { maxItems: 1000 }),
  next_sequence: Type.Integer({ minimum: 0, maximum: 9_007_199_254_740_991 }),
});
export type TunnelRevocationPageBody = Static<typeof TunnelRevocationPageSchema>;

export const TunnelSessionQuerySchema = StrictObject({
  page: Type.Optional(Type.Integer({ minimum: 1, default: 1 })),
  page_size: Type.Optional(Type.Integer({ minimum: 1, maximum: 100, default: 25 })),
  status: Type.Optional(Type.Union([
    Type.Literal('active'),
    Type.Literal('terminated'),
    Type.Literal('expired'),
  ])),
  gateway_id: Type.Optional(GatewayIdSchema),
});
export type TunnelSessionQuery = Static<typeof TunnelSessionQuerySchema>;

export const GatewayRuntimeHeartbeatBodySchema = StrictObject({
  reported_state: Type.Union([
    Type.Literal('ready'),
    Type.Literal('degraded'),
    Type.Literal('unavailable'),
  ]),
  accepting_new_sessions: Type.Boolean(),
  active_sessions: Type.Integer({ minimum: 0, maximum: 1_000_000 }),
  maximum_sessions: Type.Integer({ minimum: 1, maximum: 1_000_000 }),
  policy_generation: Type.Integer({ minimum: 0, maximum: 9_007_199_254_740_991 }),
  policy_epoch: Type.Integer({ minimum: 0, maximum: 9_007_199_254_740_991 }),
  firewall_generation: Type.Integer({ minimum: 0, maximum: 9_007_199_254_740_991 }),
});
export type GatewayRuntimeHeartbeatBody = Static<typeof GatewayRuntimeHeartbeatBodySchema>;

export const GatewayIdParamsSchema = StrictObject({
  gateway_id: GatewayIdSchema,
});
export type GatewayIdParams = Static<typeof GatewayIdParamsSchema>;

export const GatewayDesiredStateBodySchema = StrictObject({
  desired_state: Type.Union([
    Type.Literal('active'),
    Type.Literal('draining'),
    Type.Literal('disabled'),
  ]),
  expected_control_version: Type.Integer({ minimum: 0, maximum: 9_007_199_254_740_991 }),
});
export type GatewayDesiredStateBody = Static<typeof GatewayDesiredStateBodySchema>;

export const UpsertDeviceTunnelCredentialBodySchema = StrictObject({
  certificate_thumbprint_sha256: Sha256ThumbprintSchema,
  public_key_spki_sha256: Nullable(Type.String({ pattern: '^[A-Fa-f0-9]{64}$' })),
  status: Type.Union([Type.Literal('active'), Type.Literal('revoked'), Type.Literal('replaced')]),
  not_before: TimestampSchema,
  not_after: TimestampSchema,
  revoked_at: Nullable(TimestampSchema),
  expected_version: Type.Optional(Type.Integer({ minimum: 1 })),
});
export type UpsertDeviceTunnelCredentialBody = Static<typeof UpsertDeviceTunnelCredentialBodySchema>;

export function pageRequest(query: PageQuery): { page: number; page_size: number; search?: string; status?: string } {
  const result: { page: number; page_size: number; search?: string; status?: string } = { page: query.page ?? 1, page_size: query.page_size ?? 25 };
  if (query.search !== undefined) result.search = query.search;
  if (query.status !== undefined) result.status = query.status;
  return result;
}
