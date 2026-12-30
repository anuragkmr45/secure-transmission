import {
  createPublicKey,
  verify,
} from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import { GatewayAgentError } from './errors.mjs';
import {
  GATEWAY_ID_PATTERN,
  SHA256_PATTERN,
} from './validation.mjs';
import {
  isSignedEnvelopeV2,
  verifySignedEnvelopeV2,
} from '../../shared/signed-envelope-v2.mjs';

export const APPLY_ACKNOWLEDGEMENT_FORMAT =
  'secure-transmission.firewall-apply-ack.v1';
export const APPLY_ACKNOWLEDGEMENT_SIGNATURE_CONTEXT = Buffer.from(
  'SecureTransmission Firewall Kernel Apply Acknowledgement v1\0',
  'utf8',
);
export const APPLY_ACKNOWLEDGEMENT_V2_CONTEXT = 'firewall_ack';

const IDENTIFIER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const TIMESTAMP_PATTERN =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d\.\d{3}Z$/u;

function invalidAcknowledgement(message, cause = undefined) {
  return new GatewayAgentError(
    'INVALID_FIREWALL_APPLY_ACKNOWLEDGEMENT',
    message,
    cause === undefined ? undefined : { cause },
  );
}

export function isUnsafeAcknowledgementFileMetadata(metadata, platform) {
  return (
    !metadata.isFile()
    || metadata.isSymbolicLink()
    || metadata.size < 1
    || metadata.size > 16_384
    || (
      platform !== 'win32'
      && (
        metadata.uid !== 0
        || (metadata.mode & 0o027) !== 0
      )
    )
  );
}

function requirePlainObject(value, name) {
  if (
    value === null
    || typeof value !== 'object'
    || Array.isArray(value)
    || Object.getPrototypeOf(value) !== Object.prototype
  ) {
    throw invalidAcknowledgement(`${name} must be a plain JSON object`);
  }
}

function requireExactKeys(value, expected, name) {
  requirePlainObject(value, name);
  const actual = Object.keys(value).sort();
  const sortedExpected = [...expected].sort();
  if (
    actual.length !== sortedExpected.length
    || actual.some((key, index) => key !== sortedExpected[index])
  ) {
    throw invalidAcknowledgement(`${name} has unsupported or missing fields`);
  }
}

function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw invalidAcknowledgement('Acknowledgement JSON contains a non-safe integer');
    }
    return String(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(',')}]`;
  }
  if (typeof value === 'object') {
    requirePlainObject(value, 'Acknowledgement JSON value');
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(',')}}`;
  }
  throw invalidAcknowledgement('Acknowledgement JSON contains an unsupported value');
}

function decodeCanonicalBase64Url(value, name, maximumBytes) {
  if (
    typeof value !== 'string'
    || value.length === 0
    || !/^[A-Za-z0-9_-]+$/u.test(value)
  ) {
    throw invalidAcknowledgement(`${name} must be nonempty unpadded base64url`);
  }
  const decoded = Buffer.from(value, 'base64url');
  if (
    decoded.length === 0
    || decoded.length > maximumBytes
    || decoded.toString('base64url') !== value
  ) {
    throw invalidAcknowledgement(`${name} is noncanonical or too large`);
  }
  return decoded;
}

function parseTimestamp(value, name) {
  if (typeof value !== 'string' || !TIMESTAMP_PATTERN.test(value)) {
    throw invalidAcknowledgement(
      `${name} must be UTC RFC 3339 with millisecond precision`,
    );
  }
  const milliseconds = Date.parse(value);
  if (
    !Number.isFinite(milliseconds)
    || new Date(milliseconds).toISOString() !== value
  ) {
    throw invalidAcknowledgement(`${name} is not a real timestamp`);
  }
  return milliseconds;
}

function requireNonNegativeSafeInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw invalidAcknowledgement(`${name} must be a non-negative safe integer`);
  }
  return value;
}

function requirePositiveSafeInteger(value, name) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw invalidAcknowledgement(`${name} must be a positive safe integer`);
  }
  return value;
}

function requireTrustedKeyring(value) {
  if (!(value instanceof Map) || value.size < 1 || value.size > 16) {
    throw invalidAcknowledgement(
      'Firewall acknowledgement reader keyring is invalid',
    );
  }
  for (const [keyId, entry] of value.entries()) {
    requireExactKeys(
      entry,
      ['keyId', 'notAfterMs', 'notBeforeMs', 'publicKey'],
      'Firewall acknowledgement reader trusted key',
    );
    if (
      typeof keyId !== 'string'
      || !IDENTIFIER_PATTERN.test(keyId)
      || entry.keyId !== keyId
      || !Number.isSafeInteger(entry.notBeforeMs)
      || entry.notBeforeMs < 0
      || !Number.isSafeInteger(entry.notAfterMs)
      || entry.notAfterMs <= entry.notBeforeMs
      || entry.publicKey?.asymmetricKeyType !== 'ed25519'
    ) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement reader keyring contains an invalid trusted key',
      );
    }
  }
}

function snapshotTrustedKeyring(value) {
  requireTrustedKeyring(value);
  return new Map([...value.entries()].map(([keyId, entry]) => [
    keyId,
    Object.freeze({
      keyId: entry.keyId,
      notBeforeMs: entry.notBeforeMs,
      notAfterMs: entry.notAfterMs,
      publicKey: entry.publicKey,
    }),
  ]));
}

export function validateApplyAcknowledgementKeyring(value) {
  requireExactKeys(value, ['schemaVersion', 'keys'], 'Acknowledgement keyring');
  if (
    value.schemaVersion !== 1
    || !Array.isArray(value.keys)
    || value.keys.length < 1
    || value.keys.length > 16
  ) {
    throw invalidAcknowledgement(
      'Acknowledgement keyring must have schemaVersion 1 and 1 through 16 keys',
    );
  }
  const keys = new Map();
  for (const [index, entry] of value.keys.entries()) {
    const name = `Acknowledgement keyring keys[${index}]`;
    requireExactKeys(
      entry,
      ['algorithm', 'keyId', 'notAfter', 'notBefore', 'publicKeyPem'],
      name,
    );
    if (
      entry.algorithm !== 'Ed25519'
      || typeof entry.keyId !== 'string'
      || !IDENTIFIER_PATTERN.test(entry.keyId)
      || keys.has(entry.keyId)
    ) {
      throw invalidAcknowledgement(`${name} identity is invalid or duplicated`);
    }
    const notBeforeMs = parseTimestamp(entry.notBefore, `${name}.notBefore`);
    const notAfterMs = parseTimestamp(entry.notAfter, `${name}.notAfter`);
    if (notAfterMs <= notBeforeMs) {
      throw invalidAcknowledgement(`${name} validity window is empty`);
    }
    let publicKey;
    try {
      publicKey = createPublicKey(entry.publicKeyPem);
    } catch (error) {
      throw invalidAcknowledgement(`${name} public key is invalid`, error);
    }
    if (publicKey.asymmetricKeyType !== 'ed25519') {
      throw invalidAcknowledgement(`${name} public key must be Ed25519`);
    }
    keys.set(entry.keyId, Object.freeze({
      keyId: entry.keyId,
      notBeforeMs,
      notAfterMs,
      publicKey,
    }));
  }
  return keys;
}

function parseEnvelope(value, keyring, nowMs) {
  requireExactKeys(
    value,
    ['algorithm', 'format', 'keyId', 'payload', 'signature'],
    'Firewall acknowledgement envelope',
  );
  if (
    value.algorithm !== 'Ed25519'
    || value.format !== APPLY_ACKNOWLEDGEMENT_FORMAT
    || typeof value.keyId !== 'string'
    || !IDENTIFIER_PATTERN.test(value.keyId)
  ) {
    throw invalidAcknowledgement(
      'Firewall acknowledgement envelope identity is unsupported',
    );
  }
  const trustedKey = keyring.get(value.keyId);
  if (
    trustedKey === undefined
    || nowMs < trustedKey.notBeforeMs
    || nowMs >= trustedKey.notAfterMs
  ) {
    throw invalidAcknowledgement(
      'Firewall acknowledgement signing key is not currently trusted',
    );
  }
  const payloadBytes = decodeCanonicalBase64Url(
    value.payload,
    'Firewall acknowledgement payload',
    8192,
  );
  const signature = decodeCanonicalBase64Url(
    value.signature,
    'Firewall acknowledgement signature',
    128,
  );
  if (
    signature.length !== 64
    || !verify(
      null,
      Buffer.concat([
        APPLY_ACKNOWLEDGEMENT_SIGNATURE_CONTEXT,
        payloadBytes,
      ]),
      trustedKey.publicKey,
      signature,
    )
  ) {
    throw invalidAcknowledgement(
      'Firewall acknowledgement signature verification failed',
    );
  }
  let payload;
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(payloadBytes);
    payload = JSON.parse(text);
  } catch (error) {
    throw invalidAcknowledgement(
      'Firewall acknowledgement payload is not valid UTF-8 JSON',
      error,
    );
  }
  if (canonicalJson(payload) !== text) {
    throw invalidAcknowledgement(
      'Firewall acknowledgement payload is not canonical JSON',
    );
  }
  return { payload, trustedKey };
}

function validatePayload(
  payload,
  {
    expectedGatewayId,
    expectedGeneration,
    expectedPolicyEpoch,
    expectedPolicyPayloadSha256,
    nowMs,
    maximumStalenessMs,
    futureClockSkewMs,
  },
) {
  requireExactKeys(
    payload,
    [
      'gatewayId',
      'generation',
      'highWaterGeneration',
      'kernelAppliedAt',
      'policyExpiresAt',
      'policyEpoch',
      'policyPayloadSha256',
      'schemaVersion',
      'status',
    ],
    'Firewall acknowledgement payload',
  );
  if (
    payload.schemaVersion !== 1
    || typeof payload.gatewayId !== 'string'
    || !GATEWAY_ID_PATTERN.test(payload.gatewayId)
    || payload.gatewayId !== expectedGatewayId
    || !Number.isSafeInteger(payload.highWaterGeneration)
    || payload.highWaterGeneration < 0
    || !['applied', 'degraded', 'failClosed'].includes(payload.status)
  ) {
    throw invalidAcknowledgement(
      'Firewall acknowledgement payload metadata is invalid',
    );
  }
  const kernelAppliedAtMs = parseTimestamp(
    payload.kernelAppliedAt,
    'Firewall acknowledgement kernelAppliedAt',
  );
  if (
    kernelAppliedAtMs > nowMs + futureClockSkewMs
    || nowMs - kernelAppliedAtMs > maximumStalenessMs
  ) {
    throw invalidAcknowledgement(
      'Firewall acknowledgement is stale or from the future',
    );
  }

  if (payload.status === 'failClosed') {
    if (
      payload.generation !== null
      || payload.policyEpoch !== null
      || payload.policyExpiresAt !== null
      || payload.policyPayloadSha256 !== null
    ) {
      throw invalidAcknowledgement(
        'Fail-closed acknowledgement contains an applied policy binding',
      );
    }
    if (payload.highWaterGeneration < expectedGeneration) {
      throw invalidAcknowledgement(
        'Fail-closed acknowledgement does not cover the delivered policy generation',
      );
    }
  } else {
    if (
      !Number.isSafeInteger(payload.generation)
      || payload.generation < 1
      || payload.highWaterGeneration !== payload.generation
      || !Number.isSafeInteger(payload.policyEpoch)
      || payload.policyEpoch < 1
      || typeof payload.policyPayloadSha256 !== 'string'
      || !SHA256_PATTERN.test(payload.policyPayloadSha256)
      || payload.generation !== expectedGeneration
      || payload.policyEpoch !== expectedPolicyEpoch
      || payload.policyPayloadSha256 !== expectedPolicyPayloadSha256
    ) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement does not bind the exact delivered policy',
      );
    }
    const policyExpiresAtMs = parseTimestamp(
      payload.policyExpiresAt,
      'Firewall acknowledgement policyExpiresAt',
    );
    if (policyExpiresAtMs <= kernelAppliedAtMs) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement policy expired before kernel apply',
      );
    }
    if (policyExpiresAtMs <= nowMs) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement policy has expired',
      );
    }
  }
  return Object.freeze({
    schemaVersion: 1,
    gatewayId: payload.gatewayId,
    highWaterGeneration: payload.highWaterGeneration,
    generation: payload.generation,
    policyEpoch: payload.policyEpoch,
    policyPayloadSha256: payload.policyPayloadSha256,
    policyExpiresAt: payload.policyExpiresAt,
    kernelAppliedAt: payload.kernelAppliedAt,
    status: payload.status,
  });
}

export class PolicyAcknowledgementReader {
  #keyring;
  #signedEnvelopeV2;

  constructor({
    acknowledgementFile,
    gatewayId,
    keyring,
    maximumStalenessMs,
    futureClockSkewMs,
    signedEnvelopeV2 = null,
    platform = process.platform,
  }) {
    if (
      typeof acknowledgementFile !== 'string'
      || acknowledgementFile.length === 0
      || typeof gatewayId !== 'string'
      || !GATEWAY_ID_PATTERN.test(gatewayId)
    ) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement reader configuration is invalid',
      );
    }
    this.#keyring = snapshotTrustedKeyring(keyring);
    this.#signedEnvelopeV2 = normalizeSignedEnvelopeV2ReaderOptions(
      signedEnvelopeV2,
    );
    requirePositiveSafeInteger(
      maximumStalenessMs,
      'Firewall acknowledgement maximumStalenessMs',
    );
    requireNonNegativeSafeInteger(
      futureClockSkewMs,
      'Firewall acknowledgement futureClockSkewMs',
    );
    this.acknowledgementFile = acknowledgementFile;
    this.gatewayId = gatewayId;
    this.maximumStalenessMs = maximumStalenessMs;
    this.futureClockSkewMs = futureClockSkewMs;
    this.platform = platform;
  }

  async read({
    generation,
    policyEpoch,
    policyPayloadSha256,
    nowMs,
  }) {
    requirePositiveSafeInteger(
      generation,
      'Firewall acknowledgement expected generation',
    );
    requirePositiveSafeInteger(
      policyEpoch,
      'Firewall acknowledgement expected policyEpoch',
    );
    if (
      typeof policyPayloadSha256 !== 'string'
      || !SHA256_PATTERN.test(policyPayloadSha256)
    ) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement expected policyPayloadSha256 is invalid',
      );
    }
    requireNonNegativeSafeInteger(nowMs, 'Firewall acknowledgement nowMs');
    let before;
    try {
      before = await lstat(this.acknowledgementFile);
    } catch (error) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement file is unavailable',
        error,
      );
    }
    if (isUnsafeAcknowledgementFileMetadata(before, this.platform)) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement must be a root-owned regular file with only owner write and gateway read access',
      );
    }
    let handle;
    let raw;
    try {
      handle = await open(
        this.acknowledgementFile,
        fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0),
      );
      const after = await handle.stat();
      if (
        isUnsafeAcknowledgementFileMetadata(after, this.platform)
        || after.dev !== before.dev
        || after.ino !== before.ino
        || after.size !== before.size
      ) {
        throw invalidAcknowledgement(
          'Firewall acknowledgement changed while being read',
        );
      }
      raw = await handle.readFile({ encoding: 'utf8' });
      if (
        Buffer.byteLength(raw, 'utf8') !== after.size
        || raw.includes('\u0000')
      ) {
        throw invalidAcknowledgement(
          'Firewall acknowledgement content must match the opened file size and contain text JSON only',
        );
      }
    } catch (error) {
      if (error instanceof GatewayAgentError) throw error;
      throw invalidAcknowledgement(
        'Unable to read firewall acknowledgement',
        error,
      );
    } finally {
      await handle?.close();
    }

    return this.verifySignedContents(raw, { generation, policyEpoch, policyPayloadSha256, nowMs });
  }

  // Verify a signed wire artifact independently of the file transport. The agent
  // must use read() above, including directory-entry and open-file custody checks.
  verifySignedContents(raw, { generation, policyEpoch, policyPayloadSha256, nowMs }) {
    let envelope;
    try {
      envelope = JSON.parse(raw);
    } catch (error) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement is not valid JSON',
        error,
      );
    }
    if (`${canonicalJson(envelope)}\n` !== raw) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement file is not canonical JSON',
      );
    }
    requireTrustedKeyring(this.#keyring);
    const { payload, trustedKey } = isSignedEnvelopeV2(envelope)
      ? parseSignedEnvelopeV2Acknowledgement(
          envelope,
          this.#keyring,
          this.#signedEnvelopeV2,
          nowMs,
        )
      : parseLegacyAcknowledgementEnvelope(
          envelope,
          this.#keyring,
          this.#signedEnvelopeV2,
          nowMs,
        );
    const acknowledgement = validatePayload(payload, {
      expectedGatewayId: this.gatewayId,
      expectedGeneration: generation,
      expectedPolicyEpoch: policyEpoch,
      expectedPolicyPayloadSha256: policyPayloadSha256,
      nowMs,
      maximumStalenessMs: this.maximumStalenessMs,
      futureClockSkewMs: this.futureClockSkewMs,
    });
    const kernelAppliedAtMs = Date.parse(acknowledgement.kernelAppliedAt);
    if (
      kernelAppliedAtMs < trustedKey.notBeforeMs
      || kernelAppliedAtMs >= trustedKey.notAfterMs
    ) {
      throw invalidAcknowledgement(
        'Firewall acknowledgement was signed outside its key validity window',
      );
    }
    return acknowledgement;
  }
}

function parseLegacyAcknowledgementEnvelope(envelope, keyring, signedEnvelopeV2, nowMs) {
  if (signedEnvelopeV2.mode === 'ga') {
    throw invalidAcknowledgement(
      'Production GA requires SignedEnvelopeV2 firewall acknowledgements',
    );
  }
  return parseEnvelope(envelope, keyring, nowMs);
}

function parseSignedEnvelopeV2Acknowledgement(envelope, keyring, signedEnvelopeV2, nowMs) {
  if (!signedEnvelopeV2.enabled) {
    throw invalidAcknowledgement(
      'SignedEnvelopeV2 firewall acknowledgement verifier is not configured',
    );
  }
  let verified;
  try {
    verified = verifySignedEnvelopeV2(envelope, {
      expectedContext: APPLY_ACKNOWLEDGEMENT_V2_CONTEXT,
      ed25519Keys: [...keyring.values()].map((entry) => ({
        keyId: entry.keyId,
        publicKey: entry.publicKey,
      })),
      mlDsa65Provider: signedEnvelopeV2.mlDsa65Provider,
      acceptedMlDsa65KeyIds: signedEnvelopeV2.acceptedMlDsa65KeyIds,
      minimumGenerationExclusive: signedEnvelopeV2.minimumGenerationExclusive,
    });
  } catch (error) {
    throw invalidAcknowledgement(
      'SignedEnvelopeV2 firewall acknowledgement verification failed',
      error,
    );
  }
  const trustedKey = keyring.get(verified.ed25519KeyId);
  if (
    trustedKey === undefined
    || nowMs < trustedKey.notBeforeMs
    || nowMs >= trustedKey.notAfterMs
  ) {
    throw invalidAcknowledgement(
      'SignedEnvelopeV2 firewall acknowledgement signing key is not currently trusted',
    );
  }
  const issuedAtMs = parseTimestamp(
    verified.envelope.issuedAt,
    'SignedEnvelopeV2 firewall acknowledgement issuedAt',
  );
  if (
    issuedAtMs < trustedKey.notBeforeMs ||
    issuedAtMs >= trustedKey.notAfterMs
  ) {
    throw invalidAcknowledgement(
      'SignedEnvelopeV2 firewall acknowledgement was issued outside its key validity window',
    );
  }
  const payload = verified.envelope.payload;
  if (
    !Number.isSafeInteger(payload.highWaterGeneration)
    || payload.highWaterGeneration !== verified.envelope.generation
  ) {
    throw invalidAcknowledgement(
      'SignedEnvelopeV2 firewall acknowledgement generation must match payload high-water',
    );
  }
  return { payload, trustedKey };
}

function normalizeSignedEnvelopeV2ReaderOptions(value) {
  if (value === null || value === undefined) {
    return Object.freeze({
      enabled: false,
      mode: 'migration',
      minimumGenerationExclusive: 0,
    });
  }
  requireExactKeys(
    value,
    [
      'acceptedMlDsa65KeyIds',
      'minimumGenerationExclusive',
      'mlDsa65Provider',
      'mode',
    ],
    'SignedEnvelopeV2 firewall acknowledgement reader options',
  );
  if (value.mode !== 'migration' && value.mode !== 'ga') {
    throw invalidAcknowledgement(
      'SignedEnvelopeV2 firewall acknowledgement reader mode is invalid',
    );
  }
  if (typeof value.mlDsa65Provider?.verify !== 'function') {
    throw invalidAcknowledgement(
      'SignedEnvelopeV2 firewall acknowledgement ML-DSA verifier is required',
    );
  }
  if (
    !Array.isArray(value.acceptedMlDsa65KeyIds)
    || value.acceptedMlDsa65KeyIds.length < 1
    || value.acceptedMlDsa65KeyIds.length > 16
    || value.acceptedMlDsa65KeyIds.some((keyId) =>
      typeof keyId !== 'string' || !IDENTIFIER_PATTERN.test(keyId))
  ) {
    throw invalidAcknowledgement(
      'SignedEnvelopeV2 firewall acknowledgement accepted ML-DSA key IDs are invalid',
    );
  }
  requireNonNegativeSafeInteger(
    value.minimumGenerationExclusive,
    'SignedEnvelopeV2 firewall acknowledgement minimumGenerationExclusive',
  );
  return Object.freeze({
    enabled: true,
    mode: value.mode,
    mlDsa65Provider: value.mlDsa65Provider,
    acceptedMlDsa65KeyIds: Object.freeze([...value.acceptedMlDsa65KeyIds]),
    minimumGenerationExclusive: value.minimumGenerationExclusive,
  });
}
