import https from 'node:https';
import { createHash } from 'node:crypto';
import { checkServerIdentity } from 'node:tls';
import { BrokerError, GatewayAgentError } from './errors.mjs';
import {
  GATEWAY_ID_PATTERN,
  SHA256_PATTERN,
  ipv4ToInteger,
  requirePlainObject,
  requireUuid,
} from './validation.mjs';
import { readProtectedFile } from './protected-file.mjs';
import { validateGatewayPolicyEnvelope } from './policy-delivery.mjs';

const DEFAULT_MAX_RESPONSE_BYTES = 65_536;
const ABSOLUTE_MAX_RESPONSE_BYTES = 20_000_000;
const REASON_PATTERN = /^[a-z][a-z0-9_]{0,99}$/u;
const AUTHENTICATION_METHOD_PATTERN = /^[a-z][a-z0-9_-]{0,31}$/u;
const SOURCE_ZONE_PATTERN = /^[A-Za-z0-9._:-]{1,100}$/u;
const GATEWAY_POLICY_ETAG_PATTERN = /^"st-gateway-policy-([1-9][0-9]*)"$/u;
const SESSION_RESPONSE_FUTURE_CLOCK_SKEW_MS = 30_000;
const CANONICAL_UTC_TIMESTAMP_PATTERN =
  /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/u;
const SESSION_RESPONSE_KEYS = Object.freeze([
  'application_id',
  'assertion_id',
  'authentication_methods',
  'authorization_expires_at',
  'certificate_thumbprint_sha256',
  'device_id',
  'gateway_id',
  'identity_id',
  'lease_expires_at',
  'mfa_authenticated_at',
  'policy_generation',
  'session_id',
  'source_zone',
  'started_at',
  'status',
  'tunnel_instance_id',
  'tunnel_ip',
  'user_auth_epoch',
  'version',
]);
const SESSION_RESPONSE_KEYS_WITH_TRANSPORT = Object.freeze([
  ...SESSION_RESPONSE_KEYS,
  'transport',
]);
const REVOCATION_PAGE_KEYS = Object.freeze(['items', 'next_sequence']);
const REVOCATION_EVENT_KEYS = Object.freeze([
  'gateway_id',
  'occurred_at',
  'reason',
  'sequence',
  'session_id',
  'tunnel_ip',
]);
const GATEWAY_RUNTIME_HEARTBEAT_INPUT_KEYS = Object.freeze([
  'acceptingNewSessions',
  'activeSessions',
  'firewallGeneration',
  'maximumSessions',
  'policyEpoch',
  'policyGeneration',
  'reportedState',
]);
const GATEWAY_RUNTIME_REPORTED_STATES = Object.freeze(['ready', 'degraded', 'unavailable']);
const GATEWAY_RUNTIME_MAXIMUM_SESSIONS = 1_000_000;

function invalidPolicyResponse(message, cause = undefined) {
  return new BrokerError('INVALID_GATEWAY_POLICY_RESPONSE', message, {
    rejected: true,
    cause,
  });
}

function policyEtagGeneration(value) {
  if (typeof value !== 'string') {
    throw invalidPolicyResponse('Gateway policy ETag is missing or malformed');
  }
  const match = GATEWAY_POLICY_ETAG_PATTERN.exec(value);
  const generation = match ? Number(match[1]) : Number.NaN;
  if (!Number.isSafeInteger(generation) || generation < 1) {
    throw invalidPolicyResponse('Gateway policy ETag is missing or malformed');
  }
  return generation;
}

function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new Error('policy payload contains a non-safe integer');
    }
    return String(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJson).join(',')}]`;
  }
  requirePlainObject(value, 'Gateway policy payload value');
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
    .join(',')}}`;
}

function requirePolicyPayloadKeys(payload) {
  requirePlainObject(payload, 'Gateway policy payload');
  const actual = Object.keys(payload).sort();
  const expected = [
    'expiresAt',
    'gatewayId',
    'generation',
    'issuedAt',
    'policyEpoch',
    'schemaVersion',
    'tuples',
  ].sort();
  if (
    actual.length !== expected.length
    || actual.some((key, index) => key !== expected[index])
  ) {
    throw new Error('policy payload has unsupported or missing fields');
  }
}

function validatePolicyTuple(value, index) {
  requirePlainObject(value, `Gateway policy payload tuples[${index}]`);
  const actual = Object.keys(value).sort();
  const expected = [
    'destinationIp',
    'destinationPort',
    'protocol',
    'sourceIp',
  ].sort();
  if (
    actual.length !== expected.length
    || actual.some((key, keyIndex) => key !== expected[keyIndex])
  ) {
    throw new Error(`policy payload tuple ${index} has unsupported or missing fields`);
  }
  ipv4ToInteger(value.sourceIp, `policy payload tuple ${index} sourceIp`);
  ipv4ToInteger(value.destinationIp, `policy payload tuple ${index} destinationIp`);
  if (!['tcp', 'udp'].includes(value.protocol)) {
    throw new Error(`policy payload tuple ${index} protocol is invalid`);
  }
  if (
    !Number.isSafeInteger(value.destinationPort)
    || value.destinationPort < 1
    || value.destinationPort > 65_535
  ) {
    throw new Error(`policy payload tuple ${index} destinationPort is invalid`);
  }
}

function validatePolicyTuples(value) {
  if (!Array.isArray(value) || value.length > 100_000) {
    throw new Error('policy payload tuples are invalid');
  }
  const seen = new Set();
  value.forEach((tuple, index) => {
    validatePolicyTuple(tuple, index);
    const key = [
      tuple.sourceIp,
      tuple.destinationIp,
      tuple.protocol,
      tuple.destinationPort,
    ].join('|');
    if (seen.has(key)) {
      throw new Error(`policy payload tuple ${index} duplicates an earlier tuple`);
    }
    seen.add(key);
  });
}

function policyPayloadBinding(envelope, gatewayId) {
  try {
    const bytes = Buffer.from(envelope.payload, 'base64url');
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    const payload = JSON.parse(text);
    requirePolicyPayloadKeys(payload);
    if (canonicalJson(payload) !== text) {
      throw new Error('policy payload is not canonical JSON');
    }
    if (
      payload.schemaVersion !== 1
      || payload.gatewayId !== gatewayId
      || !Number.isSafeInteger(payload.generation)
      || payload.generation < 1
    ) {
      throw new Error('payload binding is invalid');
    }
    if (!Number.isSafeInteger(payload.policyEpoch) || payload.policyEpoch < 1) {
      throw new Error('payload policy epoch is invalid');
    }
    validateTimestamp(payload.issuedAt, 'Gateway policy payload issuedAt');
    validateTimestamp(payload.expiresAt, 'Gateway policy payload expiresAt');
    if (Date.parse(payload.expiresAt) <= Date.parse(payload.issuedAt)) {
      throw new Error('policy payload expiry is invalid');
    }
    validatePolicyTuples(payload.tuples);
    return Object.freeze({
      generation: payload.generation,
      policyEpoch: payload.policyEpoch,
    });
  } catch (error) {
    throw invalidPolicyResponse('Gateway policy payload does not match this gateway, generation, and policy epoch', error);
  }
}

function validateTimestamp(value, name) {
  const parsed = typeof value === 'string' ? Date.parse(value) : Number.NaN;
  if (
    typeof value !== 'string'
    || value.length > 40
    || !CANONICAL_UTC_TIMESTAMP_PATTERN.test(value)
    || !Number.isFinite(parsed)
    || new Date(parsed).toISOString() !== value
  ) {
    throw new BrokerError('INVALID_BROKER_RESPONSE', `${name} is invalid`, { rejected: true });
  }
  return value;
}

function requireExactResponseKeys(value, keys, name) {
  requirePlainObject(value, name);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (
    actual.length !== expected.length
    || actual.some((key, index) => key !== expected[index])
  ) {
    throw new BrokerError(
      'INVALID_BROKER_RESPONSE',
      `${name} has unsupported or missing fields`,
      { rejected: true },
    );
  }
}

function validatePositiveSafeInteger(value, name) {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new BrokerError('INVALID_BROKER_RESPONSE', `${name} is invalid`, { rejected: true });
  }
  return value;
}

function invalidGatewayHeartbeatInput(message) {
  return new GatewayAgentError(
    'INVALID_GATEWAY_RUNTIME_HEARTBEAT_INPUT',
    message,
  );
}

function requireExactInputKeys(value, keys, name) {
  requirePlainObject(value, name);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (
    actual.length !== expected.length
    || actual.some((key, index) => key !== expected[index])
  ) {
    throw invalidGatewayHeartbeatInput(`${name} has unsupported or missing fields`);
  }
}

function requireSafeIntegerRange(value, name, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw invalidGatewayHeartbeatInput(`${name} is outside the permitted range`);
  }
  return value;
}

function validateGatewayHeartbeatInput(input) {
  requireExactInputKeys(
    input,
    GATEWAY_RUNTIME_HEARTBEAT_INPUT_KEYS,
    'Gateway runtime heartbeat input',
  );
  if (
    !GATEWAY_RUNTIME_REPORTED_STATES.includes(input.reportedState)
    || typeof input.acceptingNewSessions !== 'boolean'
  ) {
    throw invalidGatewayHeartbeatInput('Gateway runtime heartbeat readiness fields are invalid');
  }
  const activeSessions = requireSafeIntegerRange(
    input.activeSessions,
    'activeSessions',
    0,
    GATEWAY_RUNTIME_MAXIMUM_SESSIONS,
  );
  const maximumSessions = requireSafeIntegerRange(
    input.maximumSessions,
    'maximumSessions',
    1,
    GATEWAY_RUNTIME_MAXIMUM_SESSIONS,
  );
  const policyGeneration = requireSafeIntegerRange(
    input.policyGeneration,
    'policyGeneration',
    0,
    Number.MAX_SAFE_INTEGER,
  );
  const policyEpoch = requireSafeIntegerRange(
    input.policyEpoch,
    'policyEpoch',
    0,
    Number.MAX_SAFE_INTEGER,
  );
  const firewallGeneration = requireSafeIntegerRange(
    input.firewallGeneration,
    'firewallGeneration',
    0,
    Number.MAX_SAFE_INTEGER,
  );
  if (activeSessions > maximumSessions) {
    throw invalidGatewayHeartbeatInput('activeSessions must not exceed maximumSessions');
  }
  if (firewallGeneration > policyGeneration) {
    throw invalidGatewayHeartbeatInput('firewallGeneration must not be ahead of policyGeneration');
  }
  if (
    input.reportedState === 'ready'
    && (
      policyGeneration <= 0
      || policyEpoch <= 0
      || firewallGeneration !== policyGeneration
    )
  ) {
    throw invalidGatewayHeartbeatInput(
      'ready heartbeat input requires an exact applied policy generation and signed policy epoch',
    );
  }
  if (
    input.acceptingNewSessions
    && (
      input.reportedState !== 'ready'
      || activeSessions >= maximumSessions
      || policyGeneration <= 0
      || policyEpoch <= 0
      || firewallGeneration !== policyGeneration
    )
  ) {
    throw invalidGatewayHeartbeatInput(
      'accepting heartbeat input requires ready state, spare capacity, and exact firewall policy application',
    );
  }
  return Object.freeze({
    reportedState: input.reportedState,
    acceptingNewSessions: input.acceptingNewSessions,
    activeSessions,
    maximumSessions,
    policyGeneration,
    policyEpoch,
    firewallGeneration,
  });
}

function validateAuthenticationMethods(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 8) {
    throw new BrokerError('INVALID_BROKER_RESPONSE', 'authentication_methods is invalid', { rejected: true });
  }
  const seen = new Set();
  for (const method of value) {
    if (
      typeof method !== 'string'
      || !AUTHENTICATION_METHOD_PATTERN.test(method)
      || seen.has(method)
    ) {
      throw new BrokerError('INVALID_BROKER_RESPONSE', 'authentication_methods is invalid', { rejected: true });
    }
    seen.add(method);
  }
  if (
    !seen.has('otp')
    && !seen.has('totp')
    && !seen.has('webauthn')
    && !seen.has('smartcard')
  ) {
    throw new BrokerError('INVALID_BROKER_RESPONSE', 'authentication_methods lacks MFA proof', { rejected: true });
  }
  return Object.freeze([...value]);
}

function defaultStrongSwanTransport() {
  return Object.freeze({
    protocol: 'strongswan-ikev2',
    ikeSaId: null,
    childSaId: null,
    ikeSpiI: null,
    ikeSpiR: null,
    xfrmInterfaceId: null,
    xfrmInterfaceName: 'stxfrm0',
    negotiatedProposal: null,
    securityProfileId: 'ikev2-classical-p384-aes256gcm-sha384-v1',
    pqc: Object.freeze({
      profile: 'classical',
      additionalKeyExchange: null,
      downgradeRejected: false,
    }),
  });
}

function validateStrongSwanTransport(value) {
  if (value === undefined) return defaultStrongSwanTransport();
  requirePlainObject(value, 'Broker tunnel session transport');
  requireExactResponseKeys(value, [
    'child_sa_id',
    'ike_sa_id',
    'ike_spi_i',
    'ike_spi_r',
    'negotiated_proposal',
    'pqc',
    'protocol',
    'security_profile_id',
    'xfrm_interface_id',
    'xfrm_interface_name',
  ], 'Broker tunnel session transport');
  requirePlainObject(value.pqc, 'Broker tunnel session PQC evidence');
  requireExactResponseKeys(value.pqc, [
    'additional_key_exchange',
    'downgrade_rejected',
    'profile',
  ], 'Broker tunnel session PQC evidence');
  const identifier = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
  const spi = /^[A-Fa-f0-9]{16}$/u;
  const profileId = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/u;
  if (
    value.protocol !== 'strongswan-ikev2'
    || (value.ike_sa_id !== null && (typeof value.ike_sa_id !== 'string' || !identifier.test(value.ike_sa_id)))
    || (value.child_sa_id !== null && (typeof value.child_sa_id !== 'string' || !identifier.test(value.child_sa_id)))
    || (value.ike_spi_i !== null && (typeof value.ike_spi_i !== 'string' || !spi.test(value.ike_spi_i)))
    || (value.ike_spi_r !== null && (typeof value.ike_spi_r !== 'string' || !spi.test(value.ike_spi_r)))
    || (value.xfrm_interface_id !== null && (!Number.isSafeInteger(value.xfrm_interface_id) || value.xfrm_interface_id < 0 || value.xfrm_interface_id > 4_294_967_295))
    || (value.xfrm_interface_name !== null && (typeof value.xfrm_interface_name !== 'string' || !/^[A-Za-z0-9_.:-]{1,15}$/u.test(value.xfrm_interface_name)))
    || (value.negotiated_proposal !== null && (typeof value.negotiated_proposal !== 'string' || !/^[A-Za-z0-9+_,.-]{3,256}$/u.test(value.negotiated_proposal)))
    || typeof value.security_profile_id !== 'string'
    || !profileId.test(value.security_profile_id)
    || !['classical', 'hybrid-pqc'].includes(value.pqc.profile)
    || typeof value.pqc.downgrade_rejected !== 'boolean'
    || (value.pqc.additional_key_exchange !== null && (typeof value.pqc.additional_key_exchange !== 'string' || !/^[A-Za-z0-9._:-]{3,64}$/u.test(value.pqc.additional_key_exchange)))
    || (value.pqc.profile === 'hybrid-pqc' && value.pqc.additional_key_exchange === null)
  ) {
    throw new BrokerError('INVALID_BROKER_RESPONSE', 'Broker returned invalid strongSwan transport metadata', {
      rejected: true,
    });
  }
  const hybrid = value.pqc.profile === 'hybrid-pqc';
  const proposal = value.negotiated_proposal?.toUpperCase() ?? '';
  if (
    hybrid
      ? value.pqc.additional_key_exchange !== 'ML-KEM-768'
        || value.pqc.downgrade_rejected !== true
        || value.security_profile_id !== 'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1'
        || !proposal.includes('AES_GCM_16_256')
        || !proposal.includes('CURVE_25519')
      : value.pqc.additional_key_exchange !== null
        || value.pqc.downgrade_rejected !== false
        || value.security_profile_id !== 'ikev2-classical-p384-aes256gcm-sha384-v1'
  ) {
    throw new BrokerError('INVALID_BROKER_RESPONSE', 'Broker returned inconsistent exact transport evidence', {
      rejected: true,
    });
  }
  return Object.freeze({
    protocol: value.protocol,
    ikeSaId: value.ike_sa_id,
    childSaId: value.child_sa_id,
    ikeSpiI: value.ike_spi_i,
    ikeSpiR: value.ike_spi_r,
    xfrmInterfaceId: value.xfrm_interface_id,
    xfrmInterfaceName: value.xfrm_interface_name,
    negotiatedProposal: value.negotiated_proposal,
    securityProfileId: value.security_profile_id,
    pqc: Object.freeze({
      profile: value.pqc.profile,
      additionalKeyExchange: value.pqc.additional_key_exchange,
      downgradeRejected: value.pqc.downgrade_rejected,
    }),
  });
}

function validateSession(value, expected) {
  try {
    const allowedStatuses = expected.allowedStatuses ?? ['active'];
    requireExactResponseKeys(
      value,
      value.transport === undefined
        ? SESSION_RESPONSE_KEYS
        : SESSION_RESPONSE_KEYS_WITH_TRANSPORT,
      'Broker tunnel session',
    );
    const sessionId = requireUuid(value.session_id, 'session_id');
    requireUuid(value.assertion_id, 'assertion_id');
    requireUuid(value.identity_id, 'identity_id');
    requireUuid(value.device_id, 'device_id');
    requireUuid(value.application_id, 'application_id');
    requireUuid(value.tunnel_instance_id, 'tunnel_instance_id');
    ipv4ToInteger(value.tunnel_ip, 'tunnel_ip');
    const authenticationMethods = validateAuthenticationMethods(value.authentication_methods);
    const mfaAuthenticatedAt = validateTimestamp(value.mfa_authenticated_at, 'mfa_authenticated_at');
    const startedAt = validateTimestamp(value.started_at, 'started_at');
    const userAuthEpoch = validatePositiveSafeInteger(value.user_auth_epoch, 'user_auth_epoch');
    const policyGeneration = validatePositiveSafeInteger(value.policy_generation, 'policy_generation');
    const version = validatePositiveSafeInteger(value.version, 'version');
    if (
      typeof value.gateway_id !== 'string'
      || !GATEWAY_ID_PATTERN.test(value.gateway_id)
      || typeof value.certificate_thumbprint_sha256 !== 'string'
      || !SHA256_PATTERN.test(value.certificate_thumbprint_sha256)
      || typeof value.source_zone !== 'string'
      || !SOURCE_ZONE_PATTERN.test(value.source_zone)
      || !allowedStatuses.includes(value.status)
    ) {
      throw new Error('binding fields are invalid');
    }
    if (
      value.gateway_id !== expected.gatewayId
      || (expected.deviceId !== undefined && value.device_id !== expected.deviceId)
      || (expected.applicationId !== undefined && value.application_id !== expected.applicationId)
      || (expected.certificateThumbprint !== undefined
        && value.certificate_thumbprint_sha256 !== expected.certificateThumbprint)
      || (expected.tunnelInstanceId !== undefined && value.tunnel_instance_id !== expected.tunnelInstanceId)
      || (expected.tunnelIp !== undefined && value.tunnel_ip !== expected.tunnelIp)
      || (expected.sessionId !== undefined && sessionId !== expected.sessionId)
    ) {
      throw new Error('binding fields do not match');
    }
    const authorizationExpiresAt = validateTimestamp(value.authorization_expires_at, 'authorization_expires_at');
    const leaseExpiresAt = validateTimestamp(value.lease_expires_at, 'lease_expires_at');
    const mfaAuthenticatedAtMs = Date.parse(mfaAuthenticatedAt);
    const startedAtMs = Date.parse(startedAt);
    const leaseExpiresAtMs = Date.parse(leaseExpiresAt);
    const authorizationExpiresAtMs = Date.parse(authorizationExpiresAt);
    if (
      mfaAuthenticatedAtMs > startedAtMs
      || startedAtMs > leaseExpiresAtMs
      || leaseExpiresAtMs > authorizationExpiresAtMs
    ) {
      throw new Error('lease exceeds authorization');
    }
    if (expected.nowMs !== undefined) {
      if (
        !Number.isSafeInteger(expected.nowMs)
        || expected.nowMs < 0
        || mfaAuthenticatedAtMs > expected.nowMs + SESSION_RESPONSE_FUTURE_CLOCK_SKEW_MS
        || startedAtMs > expected.nowMs + SESSION_RESPONSE_FUTURE_CLOCK_SKEW_MS
      ) {
        throw new Error('session chronology is outside local clock tolerance');
      }
      if (
        value.status === 'active'
        && (
          leaseExpiresAtMs <= expected.nowMs
          || authorizationExpiresAtMs <= expected.nowMs
        )
      ) {
        throw new Error('session lease is not current');
      }
    }
    return Object.freeze({
      sessionId,
      assertionId: value.assertion_id,
      identityId: value.identity_id,
      userAuthEpoch,
      deviceId: value.device_id,
      applicationId: value.application_id,
      certificateThumbprint: value.certificate_thumbprint_sha256,
      tunnelInstanceId: value.tunnel_instance_id,
      tunnelIp: value.tunnel_ip,
      gatewayId: value.gateway_id,
      status: value.status,
      authenticationMethods,
      mfaAuthenticatedAt,
      policyGeneration,
      sourceZone: value.source_zone,
      startedAt,
      authorizationExpiresAt,
      leaseExpiresAt,
      transport: validateStrongSwanTransport(value.transport),
      version,
    });
  } catch (error) {
    if (error instanceof BrokerError) throw error;
    throw new BrokerError('INVALID_BROKER_RESPONSE', 'Broker returned an invalid or mismatched session', {
      rejected: true,
      cause: error,
    });
  }
}

export function createMtlsJsonTransport(
  config,
  material,
  { requestImplementation = https.request } = {},
) {
  if (typeof requestImplementation !== 'function') {
    throw new GatewayAgentError('INVALID_TRANSPORT', 'HTTPS request implementation is invalid');
  }
  const baseUrl = new URL(config.baseUrl);
  const agent = new https.Agent({
    keepAlive: true,
    maxSockets: 64,
    maxFreeSockets: 16,
    timeout: config.requestTimeoutMs,
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ca: material.ca,
    cert: material.certificate,
    key: material.privateKey,
  });

  return async function requestJson(
    method,
    relativePath,
    body = undefined,
    {
      maximumResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
      ifNoneMatch = undefined,
      returnMetadata = false,
      acceptNotModified = false,
    } = {},
  ) {
    if (!relativePath.startsWith('/') || relativePath.includes('://') || /[\r\n]/u.test(relativePath)) {
      throw new BrokerError('INVALID_BROKER_PATH', 'Broker request path is invalid');
    }
    if (
      !Number.isSafeInteger(maximumResponseBytes)
      || maximumResponseBytes < 1
      || maximumResponseBytes > ABSOLUTE_MAX_RESPONSE_BYTES
    ) {
      throw new GatewayAgentError(
        'INVALID_BROKER_RESPONSE_LIMIT',
        'Broker response size limit is invalid',
      );
    }
    if (ifNoneMatch !== undefined && !GATEWAY_POLICY_ETAG_PATTERN.test(ifNoneMatch)) {
      throw new GatewayAgentError('INVALID_POLICY_ETAG', 'Outgoing gateway policy ETag is invalid');
    }
    if (acceptNotModified && !returnMetadata) {
      throw new GatewayAgentError(
        'INVALID_TRANSPORT_OPTIONS',
        'A conditional not-modified response requires response metadata',
      );
    }
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body), 'utf8');
    if (payload !== null && payload.byteLength > 16_384) {
      throw new BrokerError('BROKER_REQUEST_TOO_LARGE', 'Broker request exceeds its size limit');
    }
    return new Promise((resolve, reject) => {
      let settled = false;
      const request = requestImplementation({
        protocol: 'https:',
        hostname: baseUrl.hostname,
        port: baseUrl.port || 443,
        path: `/api/v1${relativePath}`,
        method,
        agent,
        servername: config.serverName,
        rejectUnauthorized: true,
        checkServerIdentity: (_hostname, certificate) => checkServerIdentity(config.serverName, certificate),
        headers: {
          accept: 'application/json',
          authorization: `Bearer ${material.bearerToken}`,
          'user-agent': 'secure-transmission-gateway-agent/0.1',
          ...(ifNoneMatch === undefined ? {} : { 'if-none-match': ifNoneMatch }),
          ...(payload === null
            ? {}
            : {
                'content-type': 'application/json',
                'content-length': String(payload.byteLength),
              }),
        },
      }, (response) => {
        const chunks = [];
        let total = 0;
        const contentLength = Number(response.headers['content-length']);
        if (
          Number.isFinite(contentLength)
          && contentLength >= 0
          && contentLength > maximumResponseBytes
        ) {
          request.destroy(new Error('response too large'));
          return;
        }
        response.on('data', (chunk) => {
          total += chunk.byteLength;
          if (total > maximumResponseBytes) {
            request.destroy(new Error('response too large'));
            return;
          }
          chunks.push(chunk);
        });
        response.on('end', () => {
          if (settled) return;
          settled = true;
          const status = response.statusCode ?? 0;
          if (status === 304 && acceptNotModified) {
            if (total !== 0) {
              reject(new BrokerError(
                'INVALID_BROKER_RESPONSE',
                'Broker not-modified response unexpectedly contained a body',
                { rejected: true },
              ));
              return;
            }
            resolve(Object.freeze({
              statusCode: status,
              etag: response.headers.etag,
              value: null,
            }));
            return;
          }
          if (status < 200 || status > 299) {
            reject(new BrokerError('BROKER_REQUEST_REJECTED', `Broker returned HTTP ${status}`, {
              status,
              rejected: status >= 400 && status < 500 && status !== 408 && status !== 429,
            }));
            return;
          }
          const contentType = String(response.headers['content-type'] ?? '');
          if (!/^application\/json(?:;|$)/iu.test(contentType)) {
            reject(new BrokerError('INVALID_BROKER_RESPONSE', 'Broker response is not JSON', { rejected: true }));
            return;
          }
          try {
            const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
            const value = JSON.parse(text);
            resolve(returnMetadata
              ? Object.freeze({
                  statusCode: status,
                  etag: response.headers.etag,
                  value,
                })
              : value);
          } catch (error) {
            reject(new BrokerError('INVALID_BROKER_RESPONSE', 'Broker response JSON is invalid', {
              rejected: true,
              cause: error,
            }));
          }
        });
      });
      const timer = setTimeout(() => {
        request.destroy(new Error('request timeout'));
      }, config.requestTimeoutMs);
      timer.unref?.();
      request.once('close', () => clearTimeout(timer));
      request.once('error', (error) => {
        if (settled) return;
        settled = true;
        reject(new BrokerError('BROKER_UNAVAILABLE', 'Mutually authenticated broker request failed', {
          cause: error,
        }));
      });
      if (payload !== null) request.write(payload);
      request.end();
    });
  };
}

export class SessionBrokerClient {
  #gatewayId;
  #requestJson;
  #policyMaximumResponseBytes;
  #policyEtag = null;
  #policyGeneration = null;
  #policyEpoch = null;
  #policyPayloadSha256 = null;
  #clock;

  constructor({
    gatewayId,
    requestJson,
    policyMaximumResponseBytes = ABSOLUTE_MAX_RESPONSE_BYTES,
    clock = null,
  }) {
    if (clock !== null && typeof clock !== 'function') {
      throw new GatewayAgentError('INVALID_BROKER_CLOCK', 'Broker response clock must be a function');
    }
    this.#gatewayId = gatewayId;
    this.#requestJson = requestJson;
    this.#policyMaximumResponseBytes = policyMaximumResponseBytes;
    this.#clock = clock;
  }

  #currentTimeMs() {
    if (this.#clock === null) return undefined;
    const value = this.#clock();
    const milliseconds = value instanceof Date ? value.getTime() : Number(value);
    if (!Number.isSafeInteger(milliseconds) || milliseconds < 0) {
      throw new GatewayAgentError('INVALID_BROKER_CLOCK', 'Broker response clock returned an invalid time');
    }
    return milliseconds;
  }

  async redeem(input) {
    requireUuid(input.applicationId, 'applicationId');
    const value = await this.#requestJson('POST', '/tunnel/assertions/redeem', {
      assertion: input.assertion,
      gateway_id: this.#gatewayId,
      device_id: input.deviceId,
      application_id: input.applicationId,
      certificate_thumbprint_sha256: input.certificateThumbprint,
      tunnel_instance_id: input.tunnelInstanceId,
      client_nonce: input.clientNonce,
      tunnel_ip: input.tunnelIp,
      ...(input.transport === undefined
        ? {}
        : {
            transport: {
              protocol: input.transport.protocol,
              ike_sa_id: input.transport.ikeSaId,
              child_sa_id: input.transport.childSaId,
              ike_spi_i: input.transport.ikeSpiI,
              ike_spi_r: input.transport.ikeSpiR,
              xfrm_interface_id: input.transport.xfrmInterfaceId,
              xfrm_interface_name: input.transport.xfrmInterfaceName,
              negotiated_proposal: input.transport.negotiatedProposal,
              security_profile_id: input.transport.securityProfileId,
              pqc: {
                profile: input.transport.pqc.profile,
                additional_key_exchange: input.transport.pqc.additionalKeyExchange,
                downgrade_rejected: input.transport.pqc.downgradeRejected,
              },
            },
          }),
    });
    const { required_policy: required, ...session } = value ?? {};
    try {
      requireExactResponseKeys(required, ['minimum_epoch', 'application_ip', 'application_port', 'dns_ip'], 'Required policy');
      validatePositiveSafeInteger(required.minimum_epoch, 'minimum_epoch');
      ipv4ToInteger(required.application_ip, 'application_ip');
      ipv4ToInteger(required.dns_ip, 'dns_ip');
      if (!Number.isInteger(required.application_port) || required.application_port < 1 || required.application_port > 65535) {
        throw new Error('invalid application port');
      }
    } catch (cause) {
      throw new BrokerError('INVALID_BROKER_RESPONSE', 'Redemption lacks an exact policy requirement', { rejected: true, cause });
    }
    const validated = validateSession(session, {
      gatewayId: this.#gatewayId,
      deviceId: input.deviceId,
      applicationId: input.applicationId,
      certificateThumbprint: input.certificateThumbprint,
      tunnelInstanceId: input.tunnelInstanceId,
      tunnelIp: input.tunnelIp,
      nowMs: this.#currentTimeMs(),
    });
    return Object.freeze({ ...validated, requiredPolicy: Object.freeze({
      minimumEpoch: required.minimum_epoch, applicationIp: required.application_ip,
      applicationPort: required.application_port, dnsIp: required.dns_ip,
    }) });
  }

  async heartbeat(session) {
    const value = await this.#requestJson('POST', `/tunnel/sessions/${session.sessionId}/heartbeat`);
    return validateSession(value, {
      gatewayId: this.#gatewayId,
      sessionId: session.sessionId,
      deviceId: session.deviceId,
      ...(session.applicationId === undefined ? {} : { applicationId: session.applicationId }),
      certificateThumbprint: session.certificateThumbprint,
      tunnelInstanceId: session.tunnelInstanceId,
      tunnelIp: session.tunnelIp,
      nowMs: this.#currentTimeMs(),
    });
  }

  async terminate(sessionId, reason) {
    requireUuid(sessionId, 'sessionId');
    if (!['client_disconnect', 'gateway_shutdown', 'transport_failure', 'gateway_policy_rejected'].includes(reason)) {
      throw new GatewayAgentError('INVALID_TERMINATION_REASON', 'Broker termination reason is invalid');
    }
    const value = await this.#requestJson('DELETE', `/tunnel/sessions/${sessionId}`, { reason });
    try {
      validateSession(value, {
        gatewayId: this.#gatewayId,
        sessionId,
        allowedStatuses: ['terminated', 'expired'],
        nowMs: this.#currentTimeMs(),
      });
    } catch (error) {
      if (error instanceof BrokerError) throw error;
      throw new BrokerError('INVALID_BROKER_RESPONSE', 'Broker returned a mismatched termination response', {
        rejected: true,
        cause: error,
      });
    }
    return value;
  }

  async revocations(afterSequence, pageSize) {
    if (!Number.isSafeInteger(afterSequence) || afterSequence < 0) {
      throw new GatewayAgentError('INVALID_REVOCATION_CURSOR', 'Revocation cursor is invalid');
    }
    if (!Number.isInteger(pageSize) || pageSize < 1 || pageSize > 1000) {
      throw new GatewayAgentError('INVALID_REVOCATION_PAGE_SIZE', 'Revocation page size is invalid');
    }
    const value = await this.#requestJson(
      'GET',
      `/tunnel/revocations?after_sequence=${afterSequence}&page_size=${pageSize}`,
    );
    try {
      requireExactResponseKeys(value, REVOCATION_PAGE_KEYS, 'Broker revocation page');
      if (!Array.isArray(value.items) || value.items.length > pageSize) throw new Error('items are invalid');
      if (!Number.isSafeInteger(value.next_sequence) || value.next_sequence < afterSequence) {
        throw new Error('next_sequence is invalid');
      }
      let previous = afterSequence;
      const items = value.items.map((item) => {
        requireExactResponseKeys(item, REVOCATION_EVENT_KEYS, 'Broker revocation event');
        if (
          !Number.isSafeInteger(item.sequence)
          || item.sequence <= previous
          || item.sequence > value.next_sequence
          || item.gateway_id !== this.#gatewayId
          || typeof item.reason !== 'string'
          || !REASON_PATTERN.test(item.reason)
        ) {
          throw new Error('event is invalid');
        }
        previous = item.sequence;
        requireUuid(item.session_id, 'revocation session_id');
        ipv4ToInteger(item.tunnel_ip, 'revocation tunnel_ip');
        validateTimestamp(item.occurred_at, 'revocation occurred_at');
        return Object.freeze({
          sequence: item.sequence,
          sessionId: item.session_id,
          tunnelIp: item.tunnel_ip,
          reason: item.reason,
          occurredAt: item.occurred_at,
        });
      });
      if (items.length === 0 && value.next_sequence !== afterSequence) {
        throw new Error('empty page advanced cursor');
      }
      if (value.next_sequence < previous) throw new Error('cursor regressed');
      return Object.freeze({ items: Object.freeze(items), nextSequence: value.next_sequence });
    } catch (error) {
      if (error instanceof BrokerError) throw error;
      throw new BrokerError('INVALID_BROKER_RESPONSE', 'Broker returned an invalid revocation page', {
        rejected: true,
        cause: error,
      });
    }
  }

  async gatewayPolicy() {
    const response = await this.#requestJson(
      'GET',
      '/tunnel/gateway-policy',
      undefined,
      {
        maximumResponseBytes: this.#policyMaximumResponseBytes,
        returnMetadata: true,
        acceptNotModified: true,
        ...(this.#policyEtag === null ? {} : { ifNoneMatch: this.#policyEtag }),
      },
    );
    try {
      requirePlainObject(response, 'Gateway policy HTTP response');
      const etagGeneration = policyEtagGeneration(response.etag);
      if (response.statusCode === 304) {
        if (
          response.value !== null
          || this.#policyEtag === null
          || this.#policyGeneration === null
          || this.#policyEpoch === null
          || this.#policyPayloadSha256 === null
          || response.etag !== this.#policyEtag
          || etagGeneration !== this.#policyGeneration
        ) {
          throw invalidPolicyResponse(
            'Gateway policy not-modified response does not match the retained ETag',
          );
        }
        return Object.freeze({
          modified: false,
          etag: this.#policyEtag,
          generation: this.#policyGeneration,
          policyEpoch: this.#policyEpoch,
          policyPayloadSha256: this.#policyPayloadSha256,
        });
      }
      if (response.statusCode !== 200) {
        throw invalidPolicyResponse('Gateway policy response has an unsupported HTTP status');
      }
      const envelope = validateGatewayPolicyEnvelope(
        response.value,
        this.#policyMaximumResponseBytes,
      );
      const payloadBinding = policyPayloadBinding(envelope, this.#gatewayId);
      const payloadGeneration = payloadBinding.generation;
      const payloadPolicyEpoch = payloadBinding.policyEpoch;
      if (etagGeneration !== payloadGeneration) {
        throw invalidPolicyResponse('Gateway policy ETag does not match its signed payload generation');
      }
      if (this.#policyGeneration !== null && payloadGeneration < this.#policyGeneration) {
        throw invalidPolicyResponse('Gateway policy generation regressed');
      }
      if (this.#policyEpoch !== null && payloadPolicyEpoch < this.#policyEpoch) {
        throw invalidPolicyResponse('Gateway policy epoch regressed');
      }
      this.#policyEtag = response.etag;
      this.#policyGeneration = payloadGeneration;
      this.#policyEpoch = payloadPolicyEpoch;
      this.#policyPayloadSha256 = createHash('sha256')
        .update(Buffer.from(envelope.payload, 'base64url'))
        .digest('hex');
      return Object.freeze({
        modified: true,
        envelope,
        etag: this.#policyEtag,
        generation: this.#policyGeneration,
        policyEpoch: this.#policyEpoch,
        policyPayloadSha256: this.#policyPayloadSha256,
      });
    } catch (error) {
      if (error instanceof BrokerError) throw error;
      throw invalidPolicyResponse('Broker returned invalid gateway policy response metadata', error);
    }
  }

  async gatewayHeartbeat(input) {
    const heartbeat = validateGatewayHeartbeatInput(input);
    const value = await this.#requestJson(
      'POST',
      '/tunnel/gateways/heartbeat',
      {
        reported_state: heartbeat.reportedState,
        accepting_new_sessions: heartbeat.acceptingNewSessions,
        active_sessions: heartbeat.activeSessions,
        maximum_sessions: heartbeat.maximumSessions,
        policy_generation: heartbeat.policyGeneration,
        policy_epoch: heartbeat.policyEpoch,
        firewall_generation: heartbeat.firewallGeneration,
      },
    );
    try {
      requireExactResponseKeys(value, [
        'control_version',
        'desired_state',
        'effective_accepting_new_sessions',
        'gateway_id',
        'heartbeat_sequence',
        'lease_expires_at',
      ], 'Gateway runtime heartbeat response');
      if (
        value.gateway_id !== this.#gatewayId
        || !['active', 'draining', 'disabled'].includes(value.desired_state)
        || typeof value.effective_accepting_new_sessions !== 'boolean'
        || !Number.isSafeInteger(value.heartbeat_sequence)
        || value.heartbeat_sequence < 1
        || !Number.isSafeInteger(value.control_version)
        || value.control_version < 1
        || (
          value.effective_accepting_new_sessions
          && (
            value.desired_state !== 'active'
            || heartbeat.reportedState !== 'ready'
            || !heartbeat.acceptingNewSessions
            || heartbeat.activeSessions >= heartbeat.maximumSessions
            || heartbeat.policyGeneration < 1
            || !Number.isSafeInteger(heartbeat.policyEpoch)
            || heartbeat.policyEpoch < 1
            || heartbeat.firewallGeneration !== heartbeat.policyGeneration
          )
        )
      ) {
        throw new Error('gateway runtime heartbeat binding is invalid');
      }
      return Object.freeze({
        gatewayId: value.gateway_id,
        desiredState: value.desired_state,
        effectiveAcceptingNewSessions:
          value.effective_accepting_new_sessions,
        leaseExpiresAt: validateTimestamp(
          value.lease_expires_at,
          'lease_expires_at',
        ),
        heartbeatSequence: value.heartbeat_sequence,
        controlVersion: value.control_version,
      });
    } catch (error) {
      if (error instanceof BrokerError) throw error;
      throw new BrokerError(
        'INVALID_BROKER_RESPONSE',
        'Broker returned an invalid gateway runtime heartbeat response',
        { rejected: true, cause: error },
      );
    }
  }
}

export async function createBrokerClientFromConfig(config) {
  const [ca, certificate, privateKey, bearerToken] = await Promise.all([
    readProtectedFile(config.broker.caFile, { name: 'Broker CA bundle', maxBytes: 65_536 }),
    readProtectedFile(config.broker.clientCertificateFile, {
      name: 'Broker client certificate',
      maxBytes: 65_536,
    }),
    readProtectedFile(config.broker.clientKeyFile, { name: 'Broker client private key', maxBytes: 32_768 }),
    readProtectedFile(config.broker.bearerTokenFile, {
      name: 'Gateway-bound broker bearer token',
      maxBytes: 256,
      allowTrailingNewline: true,
    }),
  ]);
  if (!/^st_service_[A-Za-z0-9_-]{43}$/u.test(bearerToken)) {
    throw new GatewayAgentError('INVALID_BROKER_TOKEN', 'Gateway-bound broker token has an invalid format');
  }
  const requestJson = createMtlsJsonTransport(config.broker, {
    ca,
    certificate,
    privateKey,
    bearerToken,
  });
  return new SessionBrokerClient({
    gatewayId: config.gatewayId,
    requestJson,
    policyMaximumResponseBytes: config.policyDelivery.maximumResponseBytes,
    clock: () => new Date(),
  });
}
