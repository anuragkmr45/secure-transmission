import { createPublicKey, randomUUID, verify } from 'node:crypto';
import { request as httpsRequest } from 'node:https';
import { canonicalJson, sha256 } from '../audit/canonical.js';
import { DomainError, isRecord } from '../errors.js';
import {
  canonicalIntegrationPayload,
  IntegrationAdapterEngine,
  validateIntegrationSnapshot,
  type IntegrationAdapterSource,
  type IntegrationSnapshot,
  type IntegrationSnapshotPollClient,
  type IntegrationSnapshotV1,
  type IntegrationSnapshotV2,
} from './integration-adapter.js';
import type { SignatureInfo } from '../types.js';
import { assertNoDuplicateJsonObjectKeys } from './strict-json.js';

export interface IntegrationFetchResponse {
  ok: boolean;
  status: number;
  headers: { get(name: string): string | null };
  body: ReadableStream<Uint8Array> | null;
}

export type IntegrationFetch = (
  url: string,
  init: {
    method: 'GET';
    headers: Record<string, string>;
    redirect: 'error';
    signal: AbortSignal;
  },
) => Promise<IntegrationFetchResponse>;

export interface IntegrationPollingEndpointConfig {
  source: IntegrationAdapterSource;
  snapshotUrl: string;
  schemaVersion?: 1 | 2;
  allowedSigningKeyIds: readonly string[];
  allowedAlgorithms?: readonly SignatureInfo['algorithm'][];
  requestTimeoutMs?: number;
  maxBodyBytes?: number;
  bearerToken?: string;
  caPem?: string;
  clientCertificatePem?: string;
  clientPrivateKeyPem?: string;
  signingPublicKeys?: Readonly<Record<string, string>>;
  requireCryptographicSignature?: boolean;
  /**
   * Out-of-band SHA-256 anchor for the first accepted schema-v1 signed data
   * projection. Required by production configuration because schema v1 does
   * not sign its envelope freshness controls.
   */
  bootstrapPayloadDigestSha256?: string;
  /** Out-of-band SHA-256 of canonical signed schema-v2 projectionScope. */
  expectedProjectionScopeSha256?: string;
  /** Optional separately approved next scope hash for a bounded add/remove cutover. */
  nextProjectionScopeSha256?: string;
}

export interface IntegrationSnapshotMetadataVerifier {
  verify(input: {
    endpoint: NormalizedIntegrationPollingEndpoint;
    requestedSource: IntegrationAdapterSource;
    afterGeneration: number;
    snapshot: IntegrationSnapshot;
    canonicalSnapshot: string;
  }): Promise<void> | void;
}

export interface NormalizedIntegrationPollingEndpoint {
  source: IntegrationAdapterSource;
  snapshotUrl: string;
  schemaVersion: 1 | 2;
  allowedSigningKeyIds: readonly string[];
  allowedAlgorithms: readonly SignatureInfo['algorithm'][];
  requestTimeoutMs: number;
  maxBodyBytes: number;
  bearerToken?: string;
  caPem?: string;
  clientCertificatePem?: string;
  clientPrivateKeyPem?: string;
  signingPublicKeys: Readonly<Record<string, string>>;
  requireCryptographicSignature: boolean;
  bootstrapPayloadDigestSha256?: string;
  expectedProjectionScopeSha256?: string;
  nextProjectionScopeSha256?: string;
}

export interface IntegrationPollingWorkerResult {
  source: IntegrationAdapterSource;
  outcome: 'applied' | 'unchanged' | 'failed';
  highWaterGeneration: number | null;
  gapDetected: boolean;
  outboxMessageId: string | null;
  errorCode: string | null;
}

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;
const DEFAULT_MAXIMUM_SNAPSHOT_AGE_MS = 5 * 60 * 1000;
const DEFAULT_MAXIMUM_FUTURE_CLOCK_SKEW_MS = 60 * 1000;
const DEFAULT_ALLOWED_ALGORITHMS: readonly SignatureInfo['algorithm'][] = [
  'Ed25519+ML-DSA-65',
  'ML-DSA-65',
  'Ed25519',
  'external',
];

export class IntegrationHttpSnapshotPollClient implements IntegrationSnapshotPollClient {
  private readonly endpoints: Map<IntegrationAdapterSource, NormalizedIntegrationPollingEndpoint>;
  private readonly fetchImpl: IntegrationFetch;
  private readonly verifier: IntegrationSnapshotMetadataVerifier;
  private readonly clock: () => number;
  private readonly maximumSnapshotAgeMs: number;
  private readonly maximumFutureClockSkewMs: number;

  constructor(input: {
    endpoints: readonly IntegrationPollingEndpointConfig[];
    fetch?: IntegrationFetch;
    verifier?: IntegrationSnapshotMetadataVerifier;
    clock?: () => number;
    maximumSnapshotAgeMs?: number;
    maximumFutureClockSkewMs?: number;
  }) {
    if (input.endpoints.length === 0) {
      throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'At least one integration polling endpoint is required', 422);
    }
    this.endpoints = new Map();
    for (const endpoint of input.endpoints) {
      const normalized = normalizePollingEndpoint(endpoint);
      if (this.endpoints.has(normalized.source)) {
        throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Duplicate integration polling source configuration', 422);
      }
      this.endpoints.set(normalized.source, normalized);
    }
    this.fetchImpl = input.fetch ?? createEndpointHttpsFetch([...this.endpoints.values()]);
    this.verifier = input.verifier ?? new CryptographicSnapshotVerifier();
    this.clock = input.clock ?? (() => Date.now());
    this.maximumSnapshotAgeMs = boundedSnapshotTimeSetting(
      input.maximumSnapshotAgeMs ?? DEFAULT_MAXIMUM_SNAPSHOT_AGE_MS,
      'maximum snapshot age',
      1000,
      24 * 60 * 60 * 1000,
    );
    this.maximumFutureClockSkewMs = boundedSnapshotTimeSetting(
      input.maximumFutureClockSkewMs ?? DEFAULT_MAXIMUM_FUTURE_CLOCK_SKEW_MS,
      'maximum future clock skew',
      0,
      5 * 60 * 1000,
    );
  }

  async fetchSnapshot(input: { source: IntegrationAdapterSource; afterGeneration: number }): Promise<IntegrationSnapshot> {
    if (!Number.isSafeInteger(input.afterGeneration) || input.afterGeneration < 0) {
      throw new DomainError('INTEGRATION_POLL_AFTER_GENERATION_INVALID', 'Integration polling afterGeneration is invalid', 422);
    }
    const endpoint = this.endpoints.get(input.source);
    if (!endpoint) {
      throw new DomainError('INTEGRATION_POLL_SOURCE_UNCONFIGURED', 'Integration polling source is not configured', 422);
    }

    const requestUrl = new URL(endpoint.snapshotUrl);
    requestUrl.searchParams.set('after_generation', String(input.afterGeneration));
    requestUrl.searchParams.set('schema_version', String(endpoint.schemaVersion));
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), endpoint.requestTimeoutMs);
    let response: IntegrationFetchResponse;
    try {
      response = await this.fetchImpl(requestUrl.toString(), {
        method: 'GET',
        headers: {
          accept: 'application/json',
          'x-request-id': randomUUID(),
          'x-secure-transmission-source': input.source,
          'x-secure-transmission-after-generation': String(input.afterGeneration),
          ...(endpoint.bearerToken ? { authorization: `Bearer ${endpoint.bearerToken}` } : {}),
        },
        redirect: 'error',
        signal: controller.signal,
      });
    } catch (error) {
      clearTimeout(timeout);
      throw new DomainError('INTEGRATION_POLL_FETCH_FAILED', 'Integration snapshot polling request failed', 502, errorCodeDetails(error));
    }

    try {
    if (!response.ok) {
      throw new DomainError('INTEGRATION_POLL_HTTP_STATUS', 'Integration snapshot polling endpoint returned an unsuccessful status', 502, {
        status: response.status,
      });
    }
    if (response.status !== 200) {
      throw new DomainError('INTEGRATION_POLL_HTTP_STATUS', 'Integration snapshot polling endpoint must return HTTP 200', 502, {
        status: response.status,
      });
    }

    const contentType = response.headers.get('content-type') ?? '';
    if (!/^application\/json(?:;|$)/iu.test(contentType)) {
      throw new DomainError('INTEGRATION_POLL_CONTENT_TYPE_INVALID', 'Integration snapshot polling response must be application/json', 502);
    }
    if ((response.headers.get('cache-control') ?? '').trim().toLowerCase() !== 'no-store') {
      throw new DomainError('INTEGRATION_POLL_CACHE_POLICY_INVALID', 'Integration snapshot response must use Cache-Control: no-store', 502);
    }
    if (response.headers.get('content-encoding') !== null) {
      throw new DomainError('INTEGRATION_POLL_CONTENT_ENCODING_FORBIDDEN', 'Compressed integration snapshot responses are not accepted', 502);
    }

    const buffer = await readBoundedResponseBody(response, endpoint.maxBodyBytes, controller.signal);

    let bodyText: string;
    try {
      bodyText = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
    } catch {
      throw new DomainError('INTEGRATION_POLL_JSON_INVALID', 'Integration snapshot response is not valid UTF-8 JSON', 502);
    }
    try {
      assertNoDuplicateJsonObjectKeys(bodyText);
    } catch {
      throw new DomainError('INTEGRATION_POLL_JSON_AMBIGUOUS', 'Integration snapshot JSON is malformed, too deep, or contains duplicate object keys', 502);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      throw new DomainError('INTEGRATION_POLL_JSON_INVALID', 'Integration snapshot polling response is not valid JSON', 502);
    }
    if (!isRecord(parsed)) {
      throw new DomainError('INTEGRATION_POLL_JSON_INVALID', 'Integration snapshot polling response must be a JSON object', 502);
    }

    const untrustedSnapshot = parsed as unknown as IntegrationSnapshot;
    validateIntegrationSnapshot(untrustedSnapshot);
    if (untrustedSnapshot.source !== input.source || untrustedSnapshot.source !== endpoint.source) {
      throw new DomainError('INTEGRATION_POLL_SOURCE_MISMATCH', 'Integration snapshot source does not match the configured polling source', 422);
    }
    if (untrustedSnapshot.schemaVersion !== endpoint.schemaVersion) {
      throw new DomainError('INTEGRATION_POLL_SCHEMA_VERSION_UNSUPPORTED', 'Integration snapshot schema version does not match the commissioned endpoint', 422);
    }

    const receivedAtMs = this.clock();
    validateSnapshotReceiptWindow(untrustedSnapshot, receivedAtMs, {
      maximumSnapshotAgeMs: this.maximumSnapshotAgeMs,
      maximumFutureClockSkewMs: this.maximumFutureClockSkewMs,
    });

    await this.verifier.verify({
      endpoint,
      requestedSource: input.source,
      afterGeneration: input.afterGeneration,
      snapshot: untrustedSnapshot,
      canonicalSnapshot: canonicalJson(untrustedSnapshot),
    });
    const snapshot = untrustedSnapshot.schemaVersion === 1
      ? snapshotWithSignedPayloadControls(untrustedSnapshot, receivedAtMs)
      : untrustedSnapshot;
    if (snapshot.schemaVersion === 1) requireAnchoredV1Bootstrap(endpoint, input.afterGeneration, snapshot);
    if (snapshot.sourceGeneration < input.afterGeneration) {
      throw new DomainError(
        'INTEGRATION_POLL_STALE_SNAPSHOT',
        'The signed snapshot payload is older than the requested high-water generation',
        409,
      );
    }
    return snapshot;
    } finally {
      clearTimeout(timeout);
    }
  }
}

async function readBoundedResponseBody(
  response: IntegrationFetchResponse,
  maximumBytes: number,
  signal: AbortSignal,
): Promise<Buffer> {
  const declaredLengthValue = response.headers.get('content-length');
  let declaredLength: number | null = null;
  if (declaredLengthValue !== null) {
    if (!/^(?:0|[1-9][0-9]*)$/u.test(declaredLengthValue)) {
      throw new DomainError(
        'INTEGRATION_POLL_CONTENT_LENGTH_INVALID',
        'Integration snapshot Content-Length is invalid or ambiguous',
        502,
      );
    }
    declaredLength = Number(declaredLengthValue);
    if (!Number.isSafeInteger(declaredLength)) {
      throw new DomainError('INTEGRATION_POLL_CONTENT_LENGTH_INVALID', 'Integration snapshot Content-Length is unsafe', 502);
    }
    if (declaredLength > maximumBytes) {
      throw new DomainError('INTEGRATION_POLL_BODY_TOO_LARGE', 'Integration snapshot polling response is too large', 413);
    }
  }
  if (!response.body) {
    if (declaredLength !== null && declaredLength !== 0) {
      throw new DomainError('INTEGRATION_POLL_CONTENT_LENGTH_INVALID', 'Integration snapshot body length does not match Content-Length', 502);
    }
    return Buffer.alloc(0);
  }

  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  let aborted = signal.aborted;
  const abortReader = (): void => {
    aborted = true;
    void reader.cancel('integration snapshot request timed out').catch(() => undefined);
  };
  signal.addEventListener('abort', abortReader, { once: true });
  if (aborted) abortReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (aborted) {
        throw new DomainError('INTEGRATION_POLL_FETCH_FAILED', 'Integration snapshot polling request timed out while reading the response', 502);
      }
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maximumBytes) {
        await reader.cancel().catch(() => undefined);
        throw new DomainError('INTEGRATION_POLL_BODY_TOO_LARGE', 'Integration snapshot polling response is too large', 413);
      }
      chunks.push(Buffer.from(value));
    }
  } catch (error) {
    if (error instanceof DomainError) throw error;
    throw new DomainError('INTEGRATION_POLL_BODY_READ_FAILED', 'Integration snapshot polling response body could not be read', 502);
  } finally {
    signal.removeEventListener('abort', abortReader);
    reader.releaseLock();
  }
  if (declaredLength !== null && declaredLength !== totalBytes) {
    throw new DomainError('INTEGRATION_POLL_CONTENT_LENGTH_INVALID', 'Integration snapshot body length does not match Content-Length', 502);
  }
  return Buffer.concat(chunks, totalBytes);
}

function requireAnchoredV1Bootstrap(
  endpoint: NormalizedIntegrationPollingEndpoint,
  afterGeneration: number,
  snapshot: IntegrationSnapshotV1,
): void {
  if (afterGeneration !== 0) return;
  if (!endpoint.bootstrapPayloadDigestSha256) {
    throw new DomainError(
      'INTEGRATION_POLL_BOOTSTRAP_ANCHOR_REQUIRED',
      'Schema-v1 integration bootstrap requires an out-of-band signed-payload digest anchor',
      503,
    );
  }
  if (snapshot.payloadDigestSha256.toLowerCase() !== endpoint.bootstrapPayloadDigestSha256) {
    throw new DomainError(
      'INTEGRATION_POLL_BOOTSTRAP_ANCHOR_MISMATCH',
      'Integration snapshot does not match the commissioned bootstrap payload digest',
      409,
    );
  }
  if (snapshot.sourceGeneration < 1) {
    throw new DomainError(
      'INTEGRATION_POLL_BOOTSTRAP_PROJECTION_EMPTY',
      'Schema-v1 bootstrap requires a non-empty signed projection with a positive derived generation',
      409,
    );
  }
}

/**
 * Schema v1 producers sign only `data`. Therefore the envelope generation and
 * timestamps are transport hints, never high-water or freshness authorities.
 * The accepted generation is derived from the signed complete projection and
 * receipt time is local. A future full-envelope contract must use a new schema
 * version; unsupported versions already fail closed above.
 */
function snapshotWithSignedPayloadControls(
  snapshot: IntegrationSnapshotV1,
  receivedAtMs: number,
): IntegrationSnapshotV1 {
  const sourceGeneration = deriveSignedSnapshotGeneration(snapshot);
  if (snapshot.sourceGeneration < sourceGeneration) {
    throw new DomainError(
      'INTEGRATION_POLL_CONTROL_GENERATION_INCONSISTENT',
      'Integration snapshot envelope generation is behind its signed payload generation',
      422,
    );
  }
  return {
    ...snapshot,
    sourceGeneration,
    observedAt: new Date(receivedAtMs).toISOString(),
    // v1 validUntil is outside the signature. It is checked as an untrusted
    // transport bound below but is not persisted as authoritative source data.
    validUntil: null,
  };
}

export function deriveSignedSnapshotGeneration(snapshot: IntegrationSnapshotV1): number {
  if (snapshot.source === 'hexdns') {
    const records = snapshot.data.records;
    if (!Array.isArray(records)) {
      throw new DomainError(
        'INTEGRATION_POLL_SIGNED_GENERATION_UNAVAILABLE',
        'HexDNS signed snapshot data does not contain a complete records projection',
        422,
      );
    }
    return maximumSignedGeneration(records, 'sourceGeneration', 'HexDNS record');
  }
  if (snapshot.source === 'hexshield') {
    const applications = snapshot.data.applications;
    if (!Array.isArray(applications)) {
      throw new DomainError(
        'INTEGRATION_POLL_SIGNED_GENERATION_UNAVAILABLE',
        'HexShield signed snapshot data does not contain a complete applications projection',
        422,
      );
    }
    return maximumSignedGeneration(applications, 'generation', 'HexShield application');
  }
  throw new DomainError(
    'INTEGRATION_POLL_SIGNED_GENERATION_UNAVAILABLE',
    'Integration source has no commissioned signed-payload generation profile',
    422,
  );
}

function maximumSignedGeneration(values: unknown[], field: string, label: string): number {
  let maximum = 0;
  for (const value of values) {
    if (!isRecord(value)) {
      throw new DomainError(
        'INTEGRATION_POLL_SIGNED_GENERATION_UNAVAILABLE',
        `${label} projection entry is invalid`,
        422,
      );
    }
    const generation = value[field];
    if (typeof generation !== 'number' || !Number.isSafeInteger(generation) || generation < 1) {
      throw new DomainError(
        'INTEGRATION_POLL_SIGNED_GENERATION_UNAVAILABLE',
        `${label} projection entry lacks a positive signed generation`,
        422,
      );
    }
    maximum = Math.max(maximum, generation);
  }
  return maximum;
}

function validateSnapshotReceiptWindow(
  snapshot: IntegrationSnapshot,
  receivedAtMs: number,
  limits: { maximumSnapshotAgeMs: number; maximumFutureClockSkewMs: number },
): void {
  if (!Number.isSafeInteger(receivedAtMs) || receivedAtMs < 0) {
    throw new DomainError('INTEGRATION_POLL_CLOCK_INVALID', 'Integration polling clock is invalid', 500);
  }
  const observedAtMs = Date.parse(snapshot.observedAt);
  if (observedAtMs > receivedAtMs + limits.maximumFutureClockSkewMs) {
    throw new DomainError(
      'INTEGRATION_POLL_SNAPSHOT_FROM_FUTURE',
      'Integration snapshot observedAt is beyond the allowed clock skew',
      409,
    );
  }
  if (observedAtMs < receivedAtMs - limits.maximumSnapshotAgeMs) {
    throw new DomainError(
      'INTEGRATION_POLL_SNAPSHOT_TOO_OLD',
      'Integration snapshot observedAt is older than the accepted receipt window',
      409,
    );
  }
  if (snapshot.validUntil !== undefined && snapshot.validUntil !== null) {
    const validUntilMs = Date.parse(snapshot.validUntil);
    if (validUntilMs <= receivedAtMs) {
      throw new DomainError(
        'INTEGRATION_POLL_SNAPSHOT_EXPIRED',
        'Integration snapshot validity window expired before receipt',
        409,
      );
    }
  }
}

function boundedSnapshotTimeSetting(value: number, label: string, minimum: number, maximum: number): number {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', `Integration polling ${label} is invalid`, 422);
  }
  return value;
}

export class CryptographicSnapshotVerifier implements IntegrationSnapshotMetadataVerifier {
  verify(input: {
    endpoint: NormalizedIntegrationPollingEndpoint;
    snapshot: IntegrationSnapshot;
  }): void {
    if (!input.endpoint.allowedSigningKeyIds.includes(input.snapshot.signature.keyId)) {
      throw new DomainError('INTEGRATION_POLL_SIGNING_KEY_UNTRUSTED', 'Integration snapshot signing key is not allow-listed for the source', 403);
    }
    if (!input.endpoint.allowedAlgorithms.includes(input.snapshot.signature.algorithm)) {
      throw new DomainError('INTEGRATION_POLL_SIGNATURE_ALGORITHM_UNSUPPORTED', 'Integration snapshot signature algorithm is not allowed for the source', 403);
    }
    if (input.snapshot.signature.algorithm === 'external') {
      if (input.endpoint.requireCryptographicSignature) {
        throw new DomainError('INTEGRATION_POLL_SIGNATURE_REQUIRED', 'Integration snapshot requires a cryptographic signature', 403);
      }
      return;
    }
    if (input.snapshot.signature.algorithm !== 'Ed25519') {
      throw new DomainError('INTEGRATION_POLL_SIGNATURE_ALGORITHM_UNAVAILABLE', 'Configured integration signature algorithm has no runtime verifier', 501);
    }
    const publicKeyPem = input.endpoint.signingPublicKeys[input.snapshot.signature.keyId];
    const signatureBytes = snapshotSignatureBytes(input.snapshot.signature);
    if (!publicKeyPem || !signatureBytes) {
      throw new DomainError('INTEGRATION_POLL_SIGNATURE_REQUIRED', 'Integration snapshot signature or pinned public key is missing', 403);
    }
    let valid = false;
    try {
      const signatureInput = input.snapshot.schemaVersion === 2
        ? canonicalSnapshotV2SignatureInput(input.snapshot)
        : canonicalIntegrationPayload(input.snapshot.source, input.snapshot.data);
      valid = verify(
        null,
        Buffer.from(signatureInput),
        createPublicKey(publicKeyPem),
        signatureBytes,
      );
    } catch {
      valid = false;
    }
    if (!valid) throw new DomainError('INTEGRATION_POLL_SIGNATURE_INVALID', 'Integration snapshot cryptographic signature is invalid', 403);
    const receivedScopeSha256 = input.snapshot.schemaVersion === 2
      ? sha256(canonicalJson(input.snapshot.projectionScope))
      : null;
    const approvedScopeDigests = [
      input.endpoint.expectedProjectionScopeSha256,
      input.endpoint.nextProjectionScopeSha256,
    ].filter((value): value is string => value !== undefined);
    if (
      receivedScopeSha256 !== null
      && approvedScopeDigests.length > 0
      && !approvedScopeDigests.includes(receivedScopeSha256)
    ) {
      throw new DomainError(
        'INTEGRATION_POLL_PROJECTION_SCOPE_MISMATCH',
        'Integration snapshot signed projection scope does not match the commissioned scope hash',
        409,
      );
    }
  }
}

function snapshotSignatureBytes(signature: SignatureInfo): Buffer | null {
  if (signature.value) return Buffer.from(signature.value, 'base64url');
  if (signature.signature) return Buffer.from(signature.signature, 'base64');
  return null;
}

/** Backward-compatible name for callers that explicitly select metadata-only verification. */
export class AllowListSnapshotMetadataVerifier extends CryptographicSnapshotVerifier {}

export class IntegrationPollingWorker {
  private readonly clock: () => number;
  private readonly leaseTokenFactory: () => string;
  private readonly leaseTokens = new Map<IntegrationAdapterSource, string>();

  constructor(private readonly input: {
    engine: IntegrationAdapterEngine;
    client: IntegrationSnapshotPollClient;
    workerId: string;
    fenceTtlMs: number;
    clock?: () => number;
    leaseTokenFactory?: () => string;
  }) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/u.test(input.workerId)) {
      throw new DomainError('INTEGRATION_WORKER_ID_INVALID', 'Integration polling worker ID is invalid', 422);
    }
    if (!Number.isSafeInteger(input.fenceTtlMs) || input.fenceTtlMs < 1000 || input.fenceTtlMs > 300_000) {
      throw new DomainError('INTEGRATION_WORKER_FENCE_TTL_INVALID', 'Integration polling worker fence TTL is invalid', 422);
    }
    this.clock = input.clock ?? (() => Date.now());
    this.leaseTokenFactory = input.leaseTokenFactory ?? (() => randomUUID());
  }

  async pollSource(source: IntegrationAdapterSource): Promise<IntegrationPollingWorkerResult> {
    const nowMs = this.clock();
    const leaseToken = this.leaseToken(source);
    this.input.engine.acquireFence({
      source,
      workerId: this.input.workerId,
      leaseToken,
      nowMs,
      ttlMs: this.input.fenceTtlMs,
    });
    try {
      const result = await this.input.engine.pollSnapshot({
        source,
        workerId: this.input.workerId,
        leaseToken,
        nowMs,
        client: this.input.client,
      });
      return {
        source,
        outcome: result.outcome,
        highWaterGeneration: result.highWaterGeneration,
        gapDetected: result.gapDetected,
        outboxMessageId: result.outboxMessageId,
        errorCode: null,
      };
    } catch (error) {
      return {
        source,
        outcome: 'failed',
        highWaterGeneration: null,
        gapDetected: false,
        outboxMessageId: null,
        errorCode: error instanceof DomainError ? error.code : 'INTEGRATION_POLL_UNEXPECTED_FAILURE',
      };
    }
  }

  async pollAll(sources: readonly IntegrationAdapterSource[]): Promise<IntegrationPollingWorkerResult[]> {
    const results: IntegrationPollingWorkerResult[] = [];
    for (const source of sources) results.push(await this.pollSource(source));
    return results;
  }

  private leaseToken(source: IntegrationAdapterSource): string {
    const existing = this.leaseTokens.get(source);
    if (existing) return existing;
    const created = this.leaseTokenFactory();
    this.leaseTokens.set(source, created);
    return created;
  }
}

function normalizePollingEndpoint(input: IntegrationPollingEndpointConfig): NormalizedIntegrationPollingEndpoint {
  const parsed = parseSnapshotUrl(input.snapshotUrl);
  const schemaVersion = input.schemaVersion ?? 1;
  if (schemaVersion !== 1 && schemaVersion !== 2) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling schema version must be 1 or 2', 422);
  }
  if (schemaVersion === 2 && input.source !== 'hexshield') {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling schema v2 is commissioned only for HexShield', 422);
  }
  if (input.allowedSigningKeyIds.length === 0) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling endpoint requires at least one allowed signing key ID', 422);
  }
  if (new Set(input.allowedSigningKeyIds).size !== input.allowedSigningKeyIds.length) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling endpoint signing key IDs must be unique', 422);
  }
  for (const keyId of input.allowedSigningKeyIds) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u.test(keyId)) {
      throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling endpoint signing key ID is invalid', 422);
    }
  }
  const requireCryptographicSignature = input.requireCryptographicSignature ?? false;
  const allowedAlgorithms: readonly SignatureInfo['algorithm'][] = input.allowedAlgorithms
    ?? (requireCryptographicSignature ? ['Ed25519'] : DEFAULT_ALLOWED_ALGORITHMS);
  if (allowedAlgorithms.length === 0) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling endpoint requires at least one allowed signature algorithm', 422);
  }
  const requestTimeoutMs = input.requestTimeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(requestTimeoutMs) || requestTimeoutMs < 500 || requestTimeoutMs > 30_000) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling endpoint timeout is invalid', 422);
  }
  const maxBodyBytes = input.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1024 || maxBodyBytes > 10 * 1024 * 1024) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling endpoint body limit is invalid', 422);
  }
  if ((input.clientCertificatePem && !input.clientPrivateKeyPem) || (!input.clientCertificatePem && input.clientPrivateKeyPem)) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling mTLS certificate and private key must be configured together', 422);
  }
  const signingPublicKeys = input.signingPublicKeys ?? {};
  for (const keyId of Object.keys(signingPublicKeys)) {
    if (!input.allowedSigningKeyIds.includes(keyId)) {
      throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration signing public key is not present in the allowed key ID list', 422);
    }
  }
  if (requireCryptographicSignature && allowedAlgorithms.some((algorithm) => algorithm !== 'Ed25519')) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Cryptographic snapshot verification currently requires Ed25519-only configuration', 422);
  }
  let bootstrapPayloadDigestSha256: string | undefined;
  if (input.bootstrapPayloadDigestSha256 !== undefined) {
    if (!/^[a-fA-F0-9]{64}$/u.test(input.bootstrapPayloadDigestSha256)) {
      throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration bootstrap payload digest must be SHA-256 hex', 422);
    }
    bootstrapPayloadDigestSha256 = input.bootstrapPayloadDigestSha256.toLowerCase();
  }
  if (schemaVersion === 2 && bootstrapPayloadDigestSha256) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Full-envelope schema v2 must not use a schema-v1 bootstrap payload digest', 422);
  }
  let expectedProjectionScopeSha256: string | undefined;
  if (input.expectedProjectionScopeSha256 !== undefined) {
    if (!/^[a-fA-F0-9]{64}$/u.test(input.expectedProjectionScopeSha256)) {
      throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration projection scope hash must be SHA-256 hex', 422);
    }
    expectedProjectionScopeSha256 = input.expectedProjectionScopeSha256.toLowerCase();
  }
  let nextProjectionScopeSha256: string | undefined;
  if (input.nextProjectionScopeSha256 !== undefined) {
    if (!/^[a-fA-F0-9]{64}$/u.test(input.nextProjectionScopeSha256)) {
      throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration next projection scope hash must be SHA-256 hex', 422);
    }
    nextProjectionScopeSha256 = input.nextProjectionScopeSha256.toLowerCase();
  }
  if (schemaVersion === 1 && (expectedProjectionScopeSha256 || nextProjectionScopeSha256)) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Schema v1 must not configure a schema-v2 projection scope hash', 422);
  }
  if (nextProjectionScopeSha256 && !expectedProjectionScopeSha256) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'A next projection scope hash requires the current commissioned scope hash', 422);
  }
  if (nextProjectionScopeSha256 && nextProjectionScopeSha256 === expectedProjectionScopeSha256) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Current and next projection scope hashes must be distinct', 422);
  }
  return {
    source: input.source,
    snapshotUrl: parsed.toString(),
    schemaVersion,
    allowedSigningKeyIds: [...input.allowedSigningKeyIds],
    allowedAlgorithms: [...allowedAlgorithms],
    requestTimeoutMs,
    maxBodyBytes,
    ...(input.bearerToken ? { bearerToken: input.bearerToken } : {}),
    ...(input.caPem ? { caPem: input.caPem } : {}),
    ...(input.clientCertificatePem ? { clientCertificatePem: input.clientCertificatePem } : {}),
    ...(input.clientPrivateKeyPem ? { clientPrivateKeyPem: input.clientPrivateKeyPem } : {}),
    signingPublicKeys: { ...signingPublicKeys },
    requireCryptographicSignature,
    ...(bootstrapPayloadDigestSha256 ? { bootstrapPayloadDigestSha256 } : {}),
    ...(expectedProjectionScopeSha256 ? { expectedProjectionScopeSha256 } : {}),
    ...(nextProjectionScopeSha256 ? { nextProjectionScopeSha256 } : {}),
  };
}

export function canonicalSnapshotV2SignatureInput(snapshot: IntegrationSnapshotV2): string {
  return `secure-transmission.provider-snapshot.v2\0${canonicalJson({
    source: snapshot.source,
    schemaVersion: snapshot.schemaVersion,
    sourceGeneration: snapshot.sourceGeneration,
    observedAt: snapshot.observedAt,
    validUntil: snapshot.validUntil ?? null,
    payloadDigestSha256: snapshot.payloadDigestSha256,
    projectionScope: snapshot.projectionScope,
    data: snapshot.data,
  })}`;
}

function parseSnapshotUrl(value: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling endpoint URL is invalid', 422);
  }
  if (parsed.protocol !== 'https:') {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling endpoint must use HTTPS', 422);
  }
  if (parsed.username || parsed.password || parsed.hash || parsed.search) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling endpoint URL must not contain credentials, query, or fragment material', 422);
  }
  if (!parsed.hostname || parsed.hostname.includes('*')) {
    throw new DomainError('INTEGRATION_POLL_CONFIG_INVALID', 'Integration polling endpoint host is invalid', 422);
  }
  return parsed;
}

export function createEndpointHttpsFetch(endpoints: readonly NormalizedIntegrationPollingEndpoint[]): IntegrationFetch {
  const byOrigin = new Map(endpoints.map((endpoint) => [new URL(endpoint.snapshotUrl).origin, endpoint]));
  return async (url, init) => new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const endpoint = byOrigin.get(parsed.origin);
    if (!endpoint) return reject(new Error('integration endpoint origin is not configured'));
    const request = httpsRequest(parsed, {
      method: 'GET', headers: init.headers, signal: init.signal,
      ca: endpoint.caPem, cert: endpoint.clientCertificatePem, key: endpoint.clientPrivateKeyPem,
      rejectUnauthorized: true,
    }, (response) => {
      const chunks: Buffer[] = [];
      let size = 0;
      let tooLarge = false;
      response.on('data', (chunk: Buffer) => {
        size += chunk.byteLength;
        if (size > endpoint.maxBodyBytes) {
          tooLarge = true;
          response.destroy(new Error('integration response body exceeded configured limit'));
          return;
        }
        chunks.push(chunk);
      });
      response.on('end', () => {
        if (tooLarge) return;
        const body = Buffer.concat(chunks);
        resolve({
          ok: (response.statusCode ?? 500) >= 200 && (response.statusCode ?? 500) < 300,
          status: response.statusCode ?? 500,
          headers: { get: (name) => response.headers[name.toLowerCase()]?.toString() ?? null },
          body: new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(body);
              controller.close();
            },
          }),
        });
      });
      response.on('error', reject);
    });
    request.on('error', reject);
    request.end();
  });
}

function errorCodeDetails(error: unknown): { name: string; code: string | null } {
  if (error instanceof DomainError) return { name: error.name, code: error.code };
  if (error instanceof Error) return { name: error.name, code: null };
  return { name: 'UnknownError', code: null };
}
