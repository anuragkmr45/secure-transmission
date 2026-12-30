import { Type } from '@sinclair/typebox';
import { Value } from '@sinclair/typebox/value';

const timestamp = Type.String({ pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$' });
const nullableTimestamp = Type.Union([timestamp, Type.Null()]);
const nullableString = Type.Union([Type.String(), Type.Null()]);
const generation = Type.Integer({ minimum: 1, maximum: Number.MAX_SAFE_INTEGER });
const nullableGeneration = Type.Union([
  Type.Integer({ minimum: 0, maximum: Number.MAX_SAFE_INTEGER }),
  Type.Null(),
]);
const uuid = Type.String({
  pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
});

const runtimePlane = Type.Object({
  desiredGeneration: Type.Integer({ minimum: 0, maximum: Number.MAX_SAFE_INTEGER }),
  desiredVersion: Type.String(),
  deliveredVersion: nullableString,
  ackVersion: nullableString,
  nackVersion: nullableString,
  nackCode: nullableString,
  lastKnownGoodVersion: nullableString,
  acknowledged: Type.Boolean(),
}, { additionalProperties: false });

const certificate = Type.Object({
  leafFingerprint: nullableString,
  profile: Type.String(),
  chainProfileId: nullableString,
  notBefore: nullableTimestamp,
  notAfter: nullableTimestamp,
  state: Type.String(),
  revocation: Type.Union([
    Type.Literal('unknown'),
    Type.Literal('not_revoked'),
    Type.Literal('revoked_or_retired'),
  ]),
  currentGeneration: generation,
  nextGeneration: nullableGeneration,
}, { additionalProperties: false });

const route = Type.Object({
  hostSni: Type.Array(Type.String(), { minItems: 1, uniqueItems: true }),
  desiredGeneration: generation,
  deployedGeneration: Type.Integer({ minimum: 0, maximum: Number.MAX_SAFE_INTEGER }),
  configuredGeneration: Type.Integer({ minimum: 0, maximum: Number.MAX_SAFE_INTEGER }),
  ack: Type.Boolean(),
  nack: Type.Boolean(),
  lastKnownGood: nullableString,
  failureReason: nullableString,
  xds: runtimePlane,
  sds: runtimePlane,
}, { additionalProperties: false });

const backendHealth = Type.Object({
  status: Type.Union([Type.Literal('pending'), Type.Literal('healthy'), Type.Literal('unhealthy')]),
  observedAt: nullableTimestamp,
  evidenceReference: nullableString,
}, { additionalProperties: false });

const backend = Type.Object({
  backendId: uuid,
  host: Type.String(),
  port: Type.Integer({ minimum: 1, maximum: 65_535 }),
  protocol: Type.Union([Type.Literal('http'), Type.Literal('https')]),
  expectedIdentity: Type.String(),
  mtlsProfile: Type.String(),
  trustProfile: Type.String(),
  health: backendHealth,
  weight: Type.Integer({ minimum: 0, maximum: 100 }),
  priority: Type.Integer({ minimum: 0, maximum: 100 }),
}, { additionalProperties: false });

const activationEvidence = Type.Object({
  dnsObserved: Type.Boolean(),
  certificateHealthy: Type.Boolean(),
  routeAcked: Type.Boolean(),
  sdsAcked: Type.Boolean(),
  backendHealthy: Type.Boolean(),
  probePassed: Type.Boolean(),
  observedAt: nullableTimestamp,
  evidenceReference: nullableString,
}, { additionalProperties: false });

const change = Type.Object({
  status: Type.String(),
  generation,
  observedAt: nullableTimestamp,
  correlationId: Type.String(),
}, { additionalProperties: false });

const retirement = Type.Object({
  status: Type.Union([Type.Literal('none'), Type.Literal('suspended'), Type.Literal('retired')]),
  requestedAt: nullableTimestamp,
  retiredAt: nullableTimestamp,
  hexdnsChangeId: nullableString,
  hexdnsSourceGeneration: nullableGeneration,
  evidenceReference: nullableString,
}, { additionalProperties: false });

const application = Type.Object({
  applicationId: uuid,
  applicationGeneration: generation,
  generation,
  displayName: Type.String({ minLength: 1, maxLength: 200 }),
  site: Type.String({ minLength: 1, maxLength: 128 }),
  environment: Type.String({ minLength: 1, maxLength: 64 }),
  tenant: Type.String({ minLength: 1, maxLength: 128 }),
  fqdn: Type.String({ minLength: 1, maxLength: 253 }),
  vip: Type.String({ minLength: 1, maxLength: 253 }),
  listenerProtocol: Type.Literal('tls'),
  listenerPort: Type.Integer({ minimum: 1, maximum: 65_535 }),
  state: Type.Union([
    Type.Literal('pending'),
    Type.Literal('active'),
    Type.Literal('suspended'),
    Type.Literal('retired'),
  ]),
  proxyIdentity: Type.String({ minLength: 1, maxLength: 512 }),
  certificate,
  route,
  backends: Type.Array(backend, { minItems: 1 }),
  activationEvidence,
  change,
  retirement,
}, { additionalProperties: false });

const tombstone = Type.Object({
  applicationId: uuid,
  applicationGeneration: generation,
  fqdn: Type.String(),
  recordType: Type.Union([Type.Literal('A'), Type.Literal('AAAA'), Type.Literal('CNAME')]),
  expectedValues: Type.Array(Type.String(), { minItems: 1, uniqueItems: true }),
  expectedTtl: Type.Integer({ minimum: 1 }),
  hexdnsChangeId: Type.String(),
  hexdnsSourceGeneration: generation,
  removedObservedAt: timestamp,
  retiredAt: timestamp,
  evidenceReference: Type.String(),
  correlationId: Type.String(),
}, { additionalProperties: false });

export const HexShieldSnapshotDataV2Schema = Type.Object({
  applications: Type.Array(application),
  tombstones: Type.Array(tombstone),
}, { additionalProperties: false });

export function hexShieldSnapshotDataV2IsValid(value: unknown): boolean {
  return Value.Check(HexShieldSnapshotDataV2Schema, value);
}

