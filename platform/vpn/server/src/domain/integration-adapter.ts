import { randomUUID } from 'node:crypto';
import { canonicalJson, sha256 } from '../audit/canonical.js';
import { DomainError } from '../errors.js';
import type { IntegrationSourceStatus, JsonObject, JsonValue, SignatureInfo } from '../types.js';
import { hexShieldSnapshotDataV2IsValid } from './hexshield-snapshot-v2-contract.js';

export type IntegrationAdapterSource = 'hexdns' | 'hexshield';
export type IntegrationInboxStatus = 'accepted' | 'duplicate';
export type IntegrationOutboxStatus = 'pending' | 'claimed' | 'delivered' | 'dead_letter';

export interface IntegrationEventV1 {
  eventId: string;
  source: string;
  type: string;
  schemaVersion: number;
  aggregateId: string;
  aggregateVersion: number;
  generation: number;
  correlationId: string;
  changeId?: string | null;
  eventAt: string;
  validFrom: string;
  validUntil?: string | null;
  payloadDigestSha256: string;
  signature: SignatureInfo;
  data: JsonObject;
}

export interface IntegrationSnapshotV1 {
  source: string;
  schemaVersion: 1;
  sourceGeneration: number;
  observedAt: string;
  validUntil?: string | null;
  payloadDigestSha256: string;
  signature: SignatureInfo;
  data: JsonObject;
}

export interface IntegrationProjectionScope extends JsonObject {
  sites: string[];
  environments: string[];
  zones: string[];
  applicationIds: string[];
  tenants: string[];
}

export interface IntegrationSnapshotV2 {
  source: 'hexshield';
  schemaVersion: 2;
  sourceGeneration: number;
  observedAt: string;
  validUntil: string;
  payloadDigestSha256: string;
  projectionScope: IntegrationProjectionScope;
  signature: SignatureInfo;
  data: JsonObject;
}

export type IntegrationSnapshot = IntegrationSnapshotV1 | IntegrationSnapshotV2;

export interface IntegrationInboxRecord {
  event: IntegrationEventV1;
  status: IntegrationInboxStatus;
  receivedAt: string;
}

export interface IntegrationOutboxMessage {
  id: string;
  source: string;
  kind: 'integration.event.accepted' | 'integration.snapshot.applied' | 'integration.snapshot.gap_detected';
  referenceId: string;
  generation: number;
  payloadDigestSha256: string;
  status: IntegrationOutboxStatus;
  attempts: number;
  nextAttemptAt: string;
  lastErrorCode: string | null;
}

export interface IntegrationDeadLetter {
  id: string;
  source: string;
  referenceType: 'event' | 'snapshot' | 'outbox';
  referenceId: string;
  generation: number;
  errorCode: string;
  message: string;
  payloadDigestSha256: string;
  createdAt: string;
}

export interface IntegrationFenceLease {
  source: string;
  workerId: string;
  leaseToken: string;
  expiresAtMs: number;
}

export interface IntegrationAdapterEngineState {
  inbox: IntegrationInboxRecord[];
  snapshots: IntegrationSnapshot[];
  outbox: IntegrationOutboxMessage[];
  deadLetters: IntegrationDeadLetter[];
  statuses: IntegrationSourceStatus[];
  fences: IntegrationFenceLease[];
}

export interface IntegrationSnapshotPollClient {
  fetchSnapshot(input: { source: IntegrationAdapterSource; afterGeneration: number }): Promise<IntegrationSnapshot>;
}

export interface IntegrationSnapshotApplyResult {
  outcome: 'applied' | 'unchanged';
  highWaterGeneration: number;
  gapDetected: boolean;
  outboxMessageId: string | null;
}

const SUPPORTED_SOURCES = new Set(['hexdns', 'hexshield']);
const FORBIDDEN_PROPERTY_FRAGMENTS = [
  'seed',
  'rawkey',
  'privatekey',
  'private_key',
  'password',
  'passphrase',
  'token',
  'secret',
  'pfx',
  'pkcs12',
  'entropy',
];
const FORBIDDEN_STRING_MARKERS = [
  '-----BEGIN PRIVATE KEY-----',
  '-----BEGIN ENCRYPTED PRIVATE KEY-----',
  '-----BEGIN OPENVPN STATIC KEY V1-----',
  'pfx password',
  'pkcs12 bundle',
  'raw seed',
  'qrng seed',
];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$/u;
const EVENT_TYPE = /^[a-z][a-z0-9_.:-]{2,99}$/u;
const SOURCE = /^[a-z][a-z0-9_-]{2,63}$/u;
const SHA256_HEX = /^[a-f0-9]{64}$/u;
const BASE64_STANDARD = /^[A-Za-z0-9+/]+={0,2}$/u;
const MAXIMUM_ATTEMPTS = 5;

export class IntegrationAdapterEngine {
  private state: IntegrationAdapterEngineState;
  private readonly now: () => Date;
  private readonly idFactory: () => string;

  constructor(input: {
    state?: Partial<IntegrationAdapterEngineState>;
    now?: () => Date;
    idFactory?: () => string;
  } = {}) {
    this.state = normalizeState(input.state ?? {});
    this.now = input.now ?? (() => new Date());
    this.idFactory = input.idFactory ?? (() => randomUUID());
  }

  snapshot(): IntegrationAdapterEngineState {
    return cloneState(this.state);
  }

  acquireFence(input: {
    source: IntegrationAdapterSource;
    workerId: string;
    leaseToken: string;
    nowMs: number;
    ttlMs: number;
  }): IntegrationFenceLease {
    validateSource(input.source);
    if (!IDENTIFIER.test(input.workerId) || !IDENTIFIER.test(input.leaseToken)) {
      throw new DomainError('INTEGRATION_FENCE_INVALID', 'Integration fence owner or token is invalid', 422);
    }
    if (!Number.isSafeInteger(input.nowMs) || !Number.isSafeInteger(input.ttlMs) || input.ttlMs < 1 || input.ttlMs > 300_000) {
      throw new DomainError('INTEGRATION_FENCE_INVALID', 'Integration fence lease time is invalid', 422);
    }
    const current = this.state.fences.find((fence) => fence.source === input.source);
    if (current && current.expiresAtMs > input.nowMs && (current.workerId !== input.workerId || current.leaseToken !== input.leaseToken)) {
      throw new DomainError('INTEGRATION_FENCE_HELD', 'Integration source is currently fenced by another worker', 409);
    }
    const lease = {
      source: input.source,
      workerId: input.workerId,
      leaseToken: input.leaseToken,
      expiresAtMs: input.nowMs + input.ttlMs,
    };
    this.state.fences = this.state.fences.filter((fence) => fence.source !== input.source);
    this.state.fences.push(lease);
    return { ...lease };
  }

  receiveEvent(input: IntegrationEventV1): { outcome: IntegrationInboxStatus; highWaterGeneration: number; outboxMessageId: string | null } {
    validateIntegrationEventV1(input);
    const next = cloneState(this.state);
    const existing = next.inbox.find((record) => record.event.eventId === input.eventId);
    if (existing) {
      if (canonicalJson(existing.event) !== canonicalJson(normalizeEvent(input))) {
        throw new DomainError('INTEGRATION_IDEMPOTENCY_CONFLICT', 'Integration event ID was reused with different content', 409);
      }
      return { outcome: 'duplicate', highWaterGeneration: sourceStatus(next, input.source).highWaterGeneration, outboxMessageId: null };
    }
    const status = sourceStatus(next, input.source);
    if (status.updatedAt !== null && input.generation <= status.highWaterGeneration) {
      throw new DomainError('INTEGRATION_STALE_GENERATION', 'Integration event generation does not advance the source high-water mark', 409);
    }
    const receivedAt = this.now().toISOString();
    next.inbox.push({ event: normalizeEvent(input), status: 'accepted', receivedAt });
    status.status = 'healthy';
    status.highWaterGeneration = input.generation;
    status.lastEventId = input.eventId;
    status.lastEventAt = input.eventAt;
    status.lastErrorCode = null;
    status.updatedAt = receivedAt;
    const outbox = this.outboxMessage(input.source, 'integration.event.accepted', input.eventId, input.generation, input.payloadDigestSha256, receivedAt);
    next.outbox.push(outbox);
    this.state = next;
    return { outcome: 'accepted', highWaterGeneration: input.generation, outboxMessageId: outbox.id };
  }

  applySnapshot(input: IntegrationSnapshot): IntegrationSnapshotApplyResult {
    validateIntegrationSnapshot(input);
    const next = cloneState(this.state);
    const status = sourceStatus(next, input.source);
    if (status.updatedAt !== null && input.sourceGeneration < status.highWaterGeneration) {
      throw new DomainError('INTEGRATION_STALE_GENERATION', 'Integration snapshot generation is older than the source high-water mark', 409);
    }
    const existing = next.snapshots.find((snapshot) => snapshot.source === input.source);
    if (existing?.sourceGeneration === input.sourceGeneration) {
      if (existing.payloadDigestSha256 !== input.payloadDigestSha256.toLowerCase()) {
        throw new DomainError('INTEGRATION_GENERATION_CONFLICT', 'Integration snapshot generation was reused with different content', 409);
      }
      return {
        outcome: 'unchanged',
        highWaterGeneration: status.highWaterGeneration,
        gapDetected: false,
        outboxMessageId: null,
      };
    }
    const previousHighWater = status.highWaterGeneration;
    const hadPriorState = status.updatedAt !== null;
    const updatedAt = this.now().toISOString();
    next.snapshots = next.snapshots.filter((snapshot) => snapshot.source !== input.source);
    next.snapshots.push(normalizeSnapshot(input));
    status.status = 'healthy';
    status.highWaterGeneration = Math.max(status.highWaterGeneration, input.sourceGeneration);
    status.lastSnapshotGeneration = input.sourceGeneration;
    status.lastSnapshotAt = input.observedAt;
    status.lastErrorCode = null;
    status.updatedAt = updatedAt;
    const gapDetected = hadPriorState && input.sourceGeneration > previousHighWater + 1;
    const kind = gapDetected ? 'integration.snapshot.gap_detected' : 'integration.snapshot.applied';
    const outbox = this.outboxMessage(input.source, kind, `${input.source}:${input.sourceGeneration}`, input.sourceGeneration, input.payloadDigestSha256, updatedAt);
    next.outbox.push(outbox);
    if (gapDetected) {
      next.deadLetters.push(this.deadLetter(input.source, 'snapshot', `${input.source}:${input.sourceGeneration}`, input.sourceGeneration, 'integration_generation_gap', 'Snapshot generation indicates missed integration events', input.payloadDigestSha256, updatedAt));
      status.deadLetterCount += 1;
      status.lastErrorCode = 'integration_generation_gap';
      status.status = 'degraded';
    }
    this.state = next;
    return { outcome: 'applied', highWaterGeneration: status.highWaterGeneration, gapDetected, outboxMessageId: outbox.id };
  }

  async pollSnapshot(input: {
    source: IntegrationAdapterSource;
    workerId: string;
    leaseToken: string;
    nowMs: number;
    client: IntegrationSnapshotPollClient;
  }): Promise<IntegrationSnapshotApplyResult> {
    this.assertFence(input.source, input.workerId, input.leaseToken, input.nowMs);
    const status = sourceStatus(this.state, input.source);
    const snapshot = await input.client.fetchSnapshot({ source: input.source, afterGeneration: status.highWaterGeneration });
    return this.applySnapshot(snapshot);
  }

  claimDueOutbox(input: { nowMs: number; limit: number }): IntegrationOutboxMessage[] {
    if (!Number.isSafeInteger(input.nowMs) || !Number.isSafeInteger(input.limit) || input.limit < 1 || input.limit > 1000) {
      throw new DomainError('INTEGRATION_OUTBOX_CLAIM_INVALID', 'Integration outbox claim is invalid', 422);
    }
    return this.state.outbox
      .filter((message) => message.status === 'pending' && Date.parse(message.nextAttemptAt) <= input.nowMs)
      .sort((left, right) => Date.parse(left.nextAttemptAt) - Date.parse(right.nextAttemptAt) || left.id.localeCompare(right.id))
      .slice(0, input.limit)
      .map((message) => ({ ...message }));
  }

  recordOutboxFailure(input: { messageId: string; errorCode: string; nowMs: number }): IntegrationOutboxMessage {
    const message = this.state.outbox.find((candidate) => candidate.id === input.messageId);
    if (!message) throw new DomainError('INTEGRATION_OUTBOX_NOT_FOUND', 'Integration outbox message was not found', 404);
    if (message.status !== 'pending') throw new DomainError('INTEGRATION_OUTBOX_TERMINAL', 'Integration outbox message is already terminal', 409);
    if (!/^[a-z][a-z0-9_:-]{0,63}$/u.test(input.errorCode) || !Number.isSafeInteger(input.nowMs)) {
      throw new DomainError('INTEGRATION_OUTBOX_FAILURE_INVALID', 'Integration outbox failure is invalid', 422);
    }
    message.attempts += 1;
    message.lastErrorCode = input.errorCode;
    if (message.attempts >= MAXIMUM_ATTEMPTS) {
      message.status = 'dead_letter';
      const createdAt = new Date(input.nowMs).toISOString();
      this.state.deadLetters.push(this.deadLetter(message.source, 'outbox', message.id, message.generation, input.errorCode, 'Integration outbox retry budget exhausted', message.payloadDigestSha256, createdAt));
      const status = sourceStatus(this.state, message.source);
      status.status = 'degraded';
      status.deadLetterCount += 1;
      status.lastErrorCode = input.errorCode;
      status.updatedAt = createdAt;
      return { ...message };
    }
    message.nextAttemptAt = new Date(input.nowMs + retryDelayMs(message.attempts)).toISOString();
    return { ...message };
  }

  markOutboxDelivered(messageId: string): IntegrationOutboxMessage {
    const message = this.state.outbox.find((candidate) => candidate.id === messageId);
    if (!message) throw new DomainError('INTEGRATION_OUTBOX_NOT_FOUND', 'Integration outbox message was not found', 404);
    if (message.status !== 'pending') throw new DomainError('INTEGRATION_OUTBOX_TERMINAL', 'Integration outbox message is already terminal', 409);
    message.status = 'delivered';
    return { ...message };
  }

  private assertFence(source: IntegrationAdapterSource, workerId: string, leaseToken: string, nowMs: number): void {
    const fence = this.state.fences.find((candidate) => candidate.source === source);
    if (!fence || fence.workerId !== workerId || fence.leaseToken !== leaseToken || fence.expiresAtMs <= nowMs) {
      throw new DomainError('INTEGRATION_FENCE_REQUIRED', 'Integration worker does not hold a current source fence', 409);
    }
  }

  private outboxMessage(
    source: string,
    kind: IntegrationOutboxMessage['kind'],
    referenceId: string,
    generation: number,
    payloadDigestSha256: string,
    now: string,
  ): IntegrationOutboxMessage {
    return {
      id: this.idFactory(),
      source,
      kind,
      referenceId,
      generation,
      payloadDigestSha256,
      status: 'pending',
      attempts: 0,
      nextAttemptAt: now,
      lastErrorCode: null,
    };
  }

  private deadLetter(
    source: string,
    referenceType: IntegrationDeadLetter['referenceType'],
    referenceId: string,
    generation: number,
    errorCode: string,
    message: string,
    payloadDigestSha256: string,
    createdAt: string,
  ): IntegrationDeadLetter {
    return {
      id: this.idFactory(),
      source,
      referenceType,
      referenceId,
      generation,
      errorCode,
      message,
      payloadDigestSha256,
      createdAt,
    };
  }
}

export function validateIntegrationEventV1(input: IntegrationEventV1): void {
  validateSource(input.source);
  if (!UUID.test(input.eventId)) throw new DomainError('INTEGRATION_EVENT_INVALID', 'Integration event ID is invalid', 422);
  if (!EVENT_TYPE.test(input.type)) throw new DomainError('INTEGRATION_EVENT_INVALID', 'Integration event type is invalid', 422);
  validateGeneration(input.schemaVersion, 'Integration event schema version', 1);
  validateIdentifier(input.aggregateId, 'Integration event aggregate ID');
  validateGeneration(input.aggregateVersion, 'Integration event aggregate version', 0);
  validateGeneration(input.generation, 'Integration event generation', 0);
  validateIdentifier(input.correlationId, 'Integration event correlation ID');
  if (input.changeId !== undefined && input.changeId !== null) validateIdentifier(input.changeId, 'Integration event change ID');
  validateTimeWindow(input.eventAt, input.validFrom, input.validUntil ?? null, 'Integration event');
  validateSignatureInfo(input.signature);
  validatePayloadDigest(input.source, input.data, input.payloadDigestSha256);
  validateSignatureDigest(input.signature, input.payloadDigestSha256);
  assertNoForbiddenIntegrationMaterial(input.data);
  assertNoForbiddenIntegrationMaterial(input.signature as unknown as JsonObject);
  if (input.type === 'key.lifecycle') validateExternalKeyLifecycleMetadata(input.source, input.data);
}

const KEY_LIFECYCLE_FIELDS = new Set([
  'contractVersion',
  'provider',
  'custody',
  'exportable',
  'keyId',
  'predecessorKeyId',
  'rotationId',
  'purpose',
  'algorithm',
  'state',
  'publicKeyFingerprintSha256',
  'notBefore',
  'notAfter',
  'reasonCode',
]);
const KEY_PURPOSES = new Set([
  'tunnel-assertion-signing',
  'firewall-policy-signing',
  'gateway-ack-signing',
  'integration-envelope-signing',
  'service-tls',
  'device-certificate-issuing',
]);
const KEY_ALGORITHMS = new Set([
  'Ed25519',
  'ML-DSA-65',
  'Ed25519+ML-DSA-65',
  'ECDSA-P384',
  'RSA-3072',
  'external',
]);
const KEY_STATES = new Set(['staged', 'active', 'overlap', 'retired', 'revoked']);

/**
 * Provisional external-provider seam. It deliberately carries only custody,
 * public fingerprint, validity, and lifecycle metadata. HexDNS's final key
 * service contract may replace this shape, but secret/key bytes remain
 * forbidden by the integration-wide material guard above.
 */
export function validateExternalKeyLifecycleMetadata(source: string, data: JsonObject): void {
  if (source !== 'hexdns') {
    throw new DomainError('KEY_LIFECYCLE_SOURCE_INVALID', 'Key lifecycle metadata must come from the commissioned HexDNS authority', 422);
  }
  if (Object.keys(data).some((key) => !KEY_LIFECYCLE_FIELDS.has(key))) {
    throw new DomainError('KEY_LIFECYCLE_METADATA_INVALID', 'Key lifecycle metadata contains an unrecognized field', 422);
  }
  if (
    data.contractVersion !== 1
    || data.provider !== 'hexdns'
    || data.custody !== 'external-provider'
    || data.exportable !== false
    || typeof data.keyId !== 'string'
    || !IDENTIFIER.test(data.keyId)
    || typeof data.rotationId !== 'string'
    || !IDENTIFIER.test(data.rotationId)
    || typeof data.purpose !== 'string'
    || !KEY_PURPOSES.has(data.purpose)
    || typeof data.algorithm !== 'string'
    || !KEY_ALGORITHMS.has(data.algorithm)
    || typeof data.state !== 'string'
    || !KEY_STATES.has(data.state)
    || typeof data.publicKeyFingerprintSha256 !== 'string'
    || !SHA256_HEX.test(data.publicKeyFingerprintSha256.toLowerCase())
    || typeof data.notBefore !== 'string'
    || typeof data.notAfter !== 'string'
  ) {
    throw new DomainError('KEY_LIFECYCLE_METADATA_INVALID', 'Key lifecycle metadata is incomplete or invalid', 422);
  }
  validateIsoInstant(data.notBefore, 'Key lifecycle notBefore');
  validateIsoInstant(data.notAfter, 'Key lifecycle notAfter');
  if (Date.parse(data.notAfter) <= Date.parse(data.notBefore)) {
    throw new DomainError('KEY_LIFECYCLE_METADATA_INVALID', 'Key lifecycle validity window is invalid', 422);
  }
  if (
    data.predecessorKeyId !== undefined
    && data.predecessorKeyId !== null
    && (typeof data.predecessorKeyId !== 'string' || !IDENTIFIER.test(data.predecessorKeyId))
  ) {
    throw new DomainError('KEY_LIFECYCLE_METADATA_INVALID', 'Key lifecycle predecessor key ID is invalid', 422);
  }
  if (
    data.reasonCode !== undefined
    && data.reasonCode !== null
    && (typeof data.reasonCode !== 'string' || !IDENTIFIER.test(data.reasonCode))
  ) {
    throw new DomainError('KEY_LIFECYCLE_METADATA_INVALID', 'Key lifecycle reason code is invalid', 422);
  }
}

export function validateIntegrationSnapshotV1(input: IntegrationSnapshotV1): void {
  validateIntegrationSnapshotCommon(input);
  validateGeneration(input.schemaVersion, 'Integration snapshot schema version', 1);
  if (input.source === 'hexdns') validateHexDnsSnapshotData(input.data, input.sourceGeneration);
}

export function validateIntegrationSnapshotV2(input: IntegrationSnapshotV2): void {
  validateIntegrationSnapshotCommon(input);
  if (input.source !== 'hexshield' || input.schemaVersion !== 2) {
    throw new DomainError(
      'INTEGRATION_SNAPSHOT_SCHEMA_UNSUPPORTED',
      'Integration snapshot schema v2 is commissioned only for HexShield',
      422,
    );
  }
  validateGeneration(input.sourceGeneration, 'Integration snapshot source generation', 1);
  const expectedEnvelopeFields = [
    'data',
    'observedAt',
    'payloadDigestSha256',
    'projectionScope',
    'schemaVersion',
    'signature',
    'source',
    'sourceGeneration',
    'validUntil',
  ];
  if (canonicalJson(Object.keys(input).sort()) !== canonicalJson(expectedEnvelopeFields)) {
    throw new DomainError('INTEGRATION_HEXSHIELD_SNAPSHOT_INVALID', 'HexShield v2 envelope contains missing or unsupported fields', 422);
  }
  if (typeof input.validUntil !== 'string') {
    throw new DomainError(
      'INTEGRATION_VALIDITY_WINDOW_INVALID',
      'Integration snapshot schema v2 requires a signed validity deadline',
      422,
    );
  }
  validateProjectionScope(input.projectionScope);
  validateHexShieldV2Signature(input);
  validateHexShieldSnapshotDataV2(input);
}

function validateHexShieldV2Signature(input: IntegrationSnapshotV2): void {
  const expectedSignatureFields = ['algorithm', 'digestSha256', 'keyId', 'signedAt', 'value'];
  if (
    canonicalJson(Object.keys(input.signature).sort()) !== canonicalJson(expectedSignatureFields)
    || input.signature.algorithm !== 'Ed25519'
    || typeof input.signature.value !== 'string'
    || !isCanonicalBase64UrlBytes(input.signature.value, 64)
    || input.signature.signedAt !== input.observedAt
  ) {
    throw new DomainError('INTEGRATION_SIGNATURE_INVALID', 'HexShield v2 requires one closed Ed25519 signature bound to observedAt', 422);
  }
}

function validateHexShieldSnapshotDataV2(input: IntegrationSnapshotV2): void {
  if (!hexShieldSnapshotDataV2IsValid(input.data)) {
    throw new DomainError('INTEGRATION_HEXSHIELD_SNAPSHOT_INVALID', 'HexShield v2 signed data does not match the closed commissioned schema', 422);
  }
  const applications = input.data.applications as JsonObject[];
  const tombstones = input.data.tombstones as JsonObject[];
  const applicationIds = applications.map((application) => String(application.applicationId));
  const tombstoneIds = tombstones.map((tombstone) => String(tombstone.applicationId));
  if (
    new Set(applicationIds).size !== applicationIds.length
    || new Set(tombstoneIds).size !== tombstoneIds.length
    || applicationIds.some((applicationId) => tombstoneIds.includes(applicationId))
  ) {
    throw new DomainError('INTEGRATION_HEXSHIELD_SNAPSHOT_INVALID', 'HexShield v2 application and tombstone identities are ambiguous', 422);
  }
  const scopeIds = new Set(input.projectionScope.applicationIds);
  for (const projected of [...applications, ...tombstones]) {
    if (
      !scopeIds.has(String(projected.applicationId))
      || !Number.isSafeInteger(projected.applicationGeneration as number)
    ) {
      throw new DomainError('INTEGRATION_HEXSHIELD_SNAPSHOT_INVALID', 'HexShield v2 projection is outside its signed scope or has an invalid application generation', 422);
    }
  }
}

export function validateIntegrationSnapshot(input: IntegrationSnapshot): void {
  if (input.schemaVersion === 1) {
    validateIntegrationSnapshotV1(input);
    return;
  }
  if (input.schemaVersion === 2) {
    validateIntegrationSnapshotV2(input);
    return;
  }
  throw new DomainError(
    'INTEGRATION_SNAPSHOT_SCHEMA_UNSUPPORTED',
    'Integration snapshot schema version is unsupported',
    422,
  );
}

function validateIntegrationSnapshotCommon(input: IntegrationSnapshot): void {
  validateSource(input.source);
  validateGeneration(input.sourceGeneration, 'Integration snapshot source generation', 0);
  validateIsoInstant(input.observedAt, 'Integration snapshot observedAt');
  if (input.validUntil !== undefined && input.validUntil !== null) {
    validateIsoInstant(input.validUntil, 'Integration snapshot validUntil');
    if (Date.parse(input.validUntil) <= Date.parse(input.observedAt)) {
      throw new DomainError('INTEGRATION_VALIDITY_WINDOW_INVALID', 'Integration snapshot validity window is invalid', 422);
    }
  }
  validateSignatureInfo(input.signature);
  validatePayloadDigest(input.source, input.data, input.payloadDigestSha256);
  validateSignatureDigest(input.signature, input.payloadDigestSha256);
  assertNoForbiddenIntegrationMaterial(input.data);
  assertNoForbiddenIntegrationMaterial(input.signature as unknown as JsonObject);
}

function validateProjectionScope(scope: IntegrationProjectionScope): void {
  if (scope === null || typeof scope !== 'object' || Array.isArray(scope)) {
    throw new DomainError('INTEGRATION_PROJECTION_SCOPE_INVALID', 'Integration projection scope is invalid', 422);
  }
  const expected = ['applicationIds', 'environments', 'sites', 'tenants', 'zones'];
  if (canonicalJson(Object.keys(scope).sort()) !== canonicalJson(expected)) {
    throw new DomainError('INTEGRATION_PROJECTION_SCOPE_INVALID', 'Integration projection scope contains unsupported fields', 422);
  }
  for (const field of expected) {
    const values = scope[field];
    const minimum = field === 'zones' ? 0 : 1;
    if (
      !Array.isArray(values)
      || values.length < minimum
      || values.length > 1000
      || values.some((value) => typeof value !== 'string' || value.length < 1 || value.length > 253)
      || new Set(values).size !== values.length
      || canonicalJson(values) !== canonicalJson([...values].sort())
    ) {
      throw new DomainError('INTEGRATION_PROJECTION_SCOPE_INVALID', `Integration projection scope ${field} is invalid`, 422);
    }
  }
  if (scope.applicationIds.some((value) => !UUID.test(value))) {
    throw new DomainError('INTEGRATION_PROJECTION_SCOPE_INVALID', 'Integration projection scope application IDs are invalid', 422);
  }
}

export function assertSnapshotNotStale(status: IntegrationSourceStatus, snapshot: Pick<IntegrationSnapshot, 'sourceGeneration'>): void {
  if (status.updatedAt !== null && snapshot.sourceGeneration < status.highWaterGeneration) {
    throw new DomainError('INTEGRATION_STALE_GENERATION', 'Integration snapshot generation is older than the source high-water mark', 409);
  }
}

export function assertEventNotStale(status: IntegrationSourceStatus, event: Pick<IntegrationEventV1, 'generation'>): void {
  if (status.updatedAt !== null && event.generation < status.highWaterGeneration) {
    throw new DomainError('INTEGRATION_STALE_GENERATION', 'Integration event generation is older than the source high-water mark', 409);
  }
}

export function assertNoForbiddenIntegrationMaterial(value: JsonValue, keyName = ''): void {
  if (containsForbiddenMaterial(value, keyName)) {
    throw new DomainError('FORBIDDEN_KEY_MATERIAL', 'Integration payloads must not contain raw seeds, private keys, tokens, passwords, or entropy', 422);
  }
}

function validatePayloadDigest(source: string, data: JsonObject, payloadDigestSha256: string): void {
  if (typeof payloadDigestSha256 !== 'string' || !SHA256_HEX.test(payloadDigestSha256)) {
    throw new DomainError('INTEGRATION_PAYLOAD_DIGEST_INVALID', 'Integration payload digest is invalid', 422);
  }
  if (sha256(canonicalIntegrationPayload(source, data)) !== payloadDigestSha256.toLowerCase()) {
    throw new DomainError('INTEGRATION_PAYLOAD_DIGEST_MISMATCH', 'Integration payload digest does not match canonical payload data', 422);
  }
}

/**
 * HexDNS currently canonicalizes through Go's encoding/json, which escapes the
 * HTML-sensitive runes and JavaScript line separators that JSON.stringify
 * leaves literal. Keep this producer profile local to the integration lane so
 * existing Secure Transmission audit/signature formats do not change.
 */
export function canonicalIntegrationPayload(source: string, data: JsonObject): string {
  const canonical = canonicalJson(data);
  if (source !== 'hexdns') return canonical;
  return canonical
    .replaceAll('&', '\\u0026')
    .replaceAll('<', '\\u003c')
    .replaceAll('>', '\\u003e')
    .replaceAll('\u2028', '\\u2028')
    .replaceAll('\u2029', '\\u2029');
}

function validateSignatureInfo(signature: SignatureInfo): void {
  if (signature === null || typeof signature !== 'object') {
    throw new DomainError('INTEGRATION_SIGNATURE_INVALID', 'Integration signature metadata is invalid', 422);
  }
  if (!['Ed25519', 'ML-DSA-65', 'Ed25519+ML-DSA-65', 'external'].includes(signature.algorithm)) {
    throw new DomainError('INTEGRATION_SIGNATURE_INVALID', 'Integration signature algorithm is invalid', 422);
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u.test(signature.keyId)) {
    throw new DomainError('INTEGRATION_SIGNATURE_INVALID', 'Integration signature key ID is invalid', 422);
  }
  if (!SHA256_HEX.test(signature.digestSha256.toLowerCase())) {
    throw new DomainError('INTEGRATION_SIGNATURE_INVALID', 'Integration signature digest is invalid', 422);
  }
  if (signature.value !== undefined && !/^[A-Za-z0-9_-]{64,8192}$/u.test(signature.value)) {
    throw new DomainError('INTEGRATION_SIGNATURE_INVALID', 'Integration signature value is invalid', 422);
  }
  if (signature.algorithm === 'Ed25519' && signature.value !== undefined && !isCanonicalBase64UrlBytes(signature.value, 64)) {
    throw new DomainError('INTEGRATION_SIGNATURE_INVALID', 'Integration Ed25519 signature value is invalid', 422);
  }
  if (signature.value !== undefined && signature.signature !== undefined) {
    throw new DomainError('INTEGRATION_SIGNATURE_INVALID', 'Integration signature must use exactly one byte encoding field', 422);
  }
  if (signature.signature !== undefined && !isCanonicalBase64Bytes(signature.signature, 64)) {
    throw new DomainError('INTEGRATION_SIGNATURE_INVALID', 'Integration signature bytes are invalid', 422);
  }
  if (signature.publicKey !== undefined && !isCanonicalBase64Bytes(signature.publicKey, 32)) {
    throw new DomainError('INTEGRATION_SIGNATURE_INVALID', 'Integration signature public key metadata is invalid', 422);
  }
  if (signature.issuedAt !== undefined) validateIsoInstant(signature.issuedAt, 'Integration signature issuedAt');
  if (signature.signedAt !== undefined) validateIsoInstant(signature.signedAt, 'Integration signature signedAt');
}

function isCanonicalBase64Bytes(value: string, expectedBytes: number): boolean {
  if (value.length < 4 || value.length > 8192 || !BASE64_STANDARD.test(value)) return false;
  const decoded = Buffer.from(value, 'base64');
  return decoded.byteLength === expectedBytes && decoded.toString('base64') === value;
}

function isCanonicalBase64UrlBytes(value: string, expectedBytes: number): boolean {
  const decoded = Buffer.from(value, 'base64url');
  return decoded.byteLength === expectedBytes && decoded.toString('base64url') === value;
}

function validateSignatureDigest(signature: SignatureInfo, payloadDigestSha256: string): void {
  if (signature.digestSha256.toLowerCase() !== payloadDigestSha256.toLowerCase()) {
    throw new DomainError('INTEGRATION_SIGNATURE_DIGEST_MISMATCH', 'Integration signature digest does not match the payload digest', 422);
  }
}

function validateHexDnsSnapshotData(data: JsonObject, envelopeGeneration: number): void {
  if (!Array.isArray(data.records) || !Array.isArray(data.resolverViews)) {
    throw new DomainError('INTEGRATION_HEXDNS_SNAPSHOT_INVALID', 'HexDNS snapshot data requires records and resolverViews arrays', 422);
  }
  for (const value of data.records) {
    if (!isJsonObject(value)) {
      throw new DomainError('INTEGRATION_HEXDNS_SNAPSHOT_INVALID', 'HexDNS snapshot record must be an object', 422);
    }
    const owner = jsonString(value, 'owner');
    const fqdn = jsonString(value, 'fqdn');
    const type = jsonString(value, 'type');
    const recordType = jsonString(value, 'recordType');
    const applicationId = jsonString(value, 'applicationId');
    const sourceApplicationId = jsonString(value, 'sourceApplicationId');
    const state = jsonString(value, 'state');
    const withdrawal = state === 'removal_pending' || state === 'authoritatively_removed';
    const values = jsonStringArray(value, 'values', withdrawal);
    const rrset = jsonStringArray(value, 'rrset', withdrawal);
    const canonicalRRset = jsonStringArray(value, 'canonicalRRset', withdrawal);
    if (
      owner !== fqdn
      || type !== recordType
      || !['A', 'AAAA', 'CNAME'].includes(type)
      || applicationId !== sourceApplicationId
      || (!withdrawal && !['desired_state_recorded', 'authoritatively_observed', 'degraded_or_drifted'].includes(state))
      || canonicalJson(values) !== canonicalJson(rrset)
      || canonicalJson(values) !== canonicalJson(canonicalRRset)
    ) {
      throw new DomainError('INTEGRATION_HEXDNS_SNAPSHOT_INVALID', 'HexDNS snapshot record aliases are inconsistent', 422);
    }
    if (
      !Number.isSafeInteger(value.ttl as number)
      || (value.ttl as number) < 1
      || !Number.isSafeInteger(value.sourceGeneration as number)
      || (value.sourceGeneration as number) < 1
      || (value.sourceGeneration as number) > envelopeGeneration
      || typeof value.applicationGeneration !== 'string'
      || typeof value.changeId !== 'string'
      || typeof value.auditEvidenceReference !== 'string'
      || typeof value.removed !== 'boolean'
    ) {
      throw new DomainError('INTEGRATION_HEXDNS_SNAPSHOT_INVALID', 'HexDNS snapshot record metadata is invalid', 422);
    }
    if (withdrawal) {
      const proof = value.tombstone;
      const verified = state === 'authoritatively_removed';
      const expected = jsonStringArray(value, 'expectedValues');
      if (!isJsonObject(proof) || values.length !== 0 || new Set(expected).size !== expected.length
        || proof.applicationId !== applicationId || proof.applicationGeneration !== value.applicationGeneration
        || proof.changeId !== value.changeId || proof.fqdn !== fqdn || proof.recordType !== type
        || proof.expectedTtl !== value.ttl || canonicalJson(jsonStringArray(proof, 'expectedValues')) !== canonicalJson(expected)
        || proof.status !== (verified ? state : 'pending_observation')
        || proof.removed !== verified || value.removed !== verified || value.degraded !== !verified
        || proof.correlationId !== value.correlationId || proof.evidenceReference !== value.auditEvidenceReference
        || !Number.isSafeInteger(proof.sourceGeneration) || Number(proof.sourceGeneration) < 1
        || Number(proof.sourceGeneration) > Number(value.sourceGeneration)
        || (verified && (proof.sourceGeneration !== value.sourceGeneration || proof.observedAt !== value.observationTimestamp
          || typeof proof.observedAt !== 'string' || !Number.isFinite(Date.parse(proof.observedAt))))) {
        throw new DomainError('INTEGRATION_HEXDNS_SNAPSHOT_INVALID', 'HexDNS removal binding is inconsistent', 422);
      }
    } else if (value.removed || (value.tombstone !== undefined && value.tombstone !== null)) {
      throw new DomainError('INTEGRATION_HEXDNS_SNAPSHOT_INVALID', 'Active HexDNS snapshot record must not carry a tombstone', 422);
    }
  }
  if (data.resolverViews.some((view) => !isJsonObject(view))) {
    throw new DomainError('INTEGRATION_HEXDNS_SNAPSHOT_INVALID', 'HexDNS resolver view must be an object', 422);
  }
}

function isJsonObject(value: JsonValue | undefined): value is JsonObject {
  return value !== undefined && value !== null && typeof value === 'object' && !Array.isArray(value);
}

function jsonString(value: JsonObject, key: string): string {
  const child = value[key];
  if (typeof child !== 'string' || child.length === 0) {
    throw new DomainError('INTEGRATION_HEXDNS_SNAPSHOT_INVALID', `HexDNS snapshot record ${key} is invalid`, 422);
  }
  return child;
}

function jsonStringArray(value: JsonObject, key: string, allowEmpty = false): string[] {
  const child = value[key];
  if (!Array.isArray(child) || (!allowEmpty && child.length === 0) || child.some((item) => typeof item !== 'string' || item.length === 0)) {
    throw new DomainError('INTEGRATION_HEXDNS_SNAPSHOT_INVALID', `HexDNS snapshot record ${key} is invalid`, 422);
  }
  return child as string[];
}

function validateSource(value: string): asserts value is IntegrationAdapterSource {
  if (!SOURCE.test(value) || !SUPPORTED_SOURCES.has(value)) {
    throw new DomainError('INTEGRATION_SOURCE_UNSUPPORTED', 'Integration source is not supported', 422);
  }
}

function validateIdentifier(value: string, label: string): void {
  if (typeof value !== 'string' || !IDENTIFIER.test(value)) {
    throw new DomainError('INTEGRATION_IDENTIFIER_INVALID', `${label} is invalid`, 422);
  }
}

function validateGeneration(value: number, label: string, minimum: number): void {
  if (!Number.isSafeInteger(value) || value < minimum) {
    throw new DomainError('INTEGRATION_GENERATION_INVALID', `${label} is invalid`, 422);
  }
}

function validateTimeWindow(eventAt: string, validFrom: string, validUntil: string | null, label: string): void {
  validateIsoInstant(eventAt, `${label} eventAt`);
  validateIsoInstant(validFrom, `${label} validFrom`);
  if (validUntil !== null) {
    validateIsoInstant(validUntil, `${label} validUntil`);
    if (Date.parse(validUntil) <= Date.parse(validFrom)) {
      throw new DomainError('INTEGRATION_VALIDITY_WINDOW_INVALID', `${label} validity window is invalid`, 422);
    }
  }
}

function validateIsoInstant(value: string, label: string): void {
  if (typeof value !== 'string') throw new DomainError('INTEGRATION_TIMESTAMP_INVALID', `${label} is invalid`, 422);
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime()) || parsed.toISOString() !== value) {
    throw new DomainError('INTEGRATION_TIMESTAMP_INVALID', `${label} is invalid`, 422);
  }
}

function containsForbiddenMaterial(value: JsonValue, keyName = ''): boolean {
  if (keyName && FORBIDDEN_PROPERTY_FRAGMENTS.some((fragment) => normalizeForbiddenToken(keyName).includes(normalizeForbiddenToken(fragment)))) {
    return true;
  }
  if (typeof value === 'string') {
    return FORBIDDEN_STRING_MARKERS.some((marker) => value.includes(marker));
  }
  if (Array.isArray(value)) return value.some((item) => containsForbiddenMaterial(item));
  if (value && typeof value === 'object') {
    return Object.entries(value).some(([key, child]) => containsForbiddenMaterial(child, key));
  }
  return false;
}

function normalizeForbiddenToken(value: string): string {
  return value.replace(/[^A-Za-z0-9]/gu, '').toLowerCase();
}

function sourceStatus(state: IntegrationAdapterEngineState, source: string): IntegrationSourceStatus {
  let status = state.statuses.find((candidate) => candidate.source === source);
  if (!status) {
    status = {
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
    state.statuses.push(status);
  }
  return status;
}

function normalizeEvent(input: IntegrationEventV1): IntegrationEventV1 {
  return {
    ...input,
    changeId: input.changeId ?? null,
    validUntil: input.validUntil ?? null,
    payloadDigestSha256: input.payloadDigestSha256.toLowerCase(),
    signature: {
      ...input.signature,
      digestSha256: input.signature.digestSha256.toLowerCase(),
    },
  };
}

function normalizeSnapshot<T extends IntegrationSnapshot>(input: T): T {
  return {
    ...input,
    validUntil: input.validUntil ?? null,
    payloadDigestSha256: input.payloadDigestSha256.toLowerCase(),
    signature: {
      ...input.signature,
      digestSha256: input.signature.digestSha256.toLowerCase(),
    },
  } as T;
}

function retryDelayMs(attempts: number): number {
  return Math.min(30_000, 1000 * (2 ** Math.max(0, attempts - 1)));
}

function normalizeState(state: Partial<IntegrationAdapterEngineState>): IntegrationAdapterEngineState {
  return {
    inbox: state.inbox?.map((record) => ({ ...record, event: normalizeEvent(record.event) })) ?? [],
    snapshots: state.snapshots?.map((snapshot) => normalizeSnapshot(snapshot)) ?? [],
    outbox: state.outbox?.map((message) => ({ ...message })) ?? [],
    deadLetters: state.deadLetters?.map((letter) => ({ ...letter })) ?? [],
    statuses: state.statuses?.map((status) => ({ ...status })) ?? [],
    fences: state.fences?.map((fence) => ({ ...fence })) ?? [],
  };
}

function cloneState(state: IntegrationAdapterEngineState): IntegrationAdapterEngineState {
  return normalizeState(state);
}
