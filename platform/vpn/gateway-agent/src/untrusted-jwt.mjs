import { GatewayAgentError } from './errors.mjs';
import { requirePlainObject, requireUuid } from './validation.mjs';

const COMPACT_JWT_PATTERN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u;
const TUNNEL_ASSERTION_V2_PATTERN = /^stv2\.[A-Za-z0-9_-]{128,32763}$/u;

export function deviceIdFromUntrustedAssertion(assertion) {
  return bindingsFromUntrustedAssertion(assertion).deviceId;
}

export function applicationIdFromUntrustedAssertion(assertion) {
  return bindingsFromUntrustedAssertion(assertion).applicationId;
}

function bindingsFromUntrustedAssertion(assertion) {
  if (typeof assertion === 'string' && assertion.startsWith('stv2.')) {
    return bindingsFromUntrustedSignedEnvelopeV2Assertion(assertion);
  }
  if (
    typeof assertion !== 'string'
    || assertion.length < 128
    || assertion.length > 4096
    || !COMPACT_JWT_PATTERN.test(assertion)
  ) {
    throw new GatewayAgentError('INVALID_ASSERTION_SHAPE', 'Tunnel assertion is not a bounded compact JWT');
  }
  const sections = assertion.split('.');
  if (sections.length !== 3 || sections[1].length > 21_846) {
    throw new GatewayAgentError('INVALID_ASSERTION_SHAPE', 'Tunnel assertion payload is invalid');
  }
  let payloadBytes;
  try {
    payloadBytes = Buffer.from(sections[1], 'base64url');
  } catch {
    throw new GatewayAgentError('INVALID_ASSERTION_SHAPE', 'Tunnel assertion payload is invalid');
  }
  if (
    payloadBytes.byteLength === 0
    || payloadBytes.byteLength > 16_384
    || payloadBytes.toString('base64url') !== sections[1]
  ) {
    throw new GatewayAgentError('INVALID_ASSERTION_SHAPE', 'Tunnel assertion payload is invalid');
  }
  let payload;
  try {
    payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payloadBytes));
  } catch {
    throw new GatewayAgentError('INVALID_ASSERTION_SHAPE', 'Tunnel assertion payload is invalid');
  }
  requirePlainObject(payload, 'Tunnel assertion payload');
  // This value is intentionally untrusted. It is only used to construct the
  // broker redemption request; the broker verifies the signature and every
  // binding before authorizing.
  return {
    deviceId: requireUuid(payload.device_id, 'Tunnel assertion device_id'),
    applicationId: requireUuid(payload.application_id, 'Tunnel assertion application_id'),
  };
}

function bindingsFromUntrustedSignedEnvelopeV2Assertion(assertion) {
  if (
    typeof assertion !== 'string'
    || assertion.length < 128
    || assertion.length > 32 * 1024
    || !TUNNEL_ASSERTION_V2_PATTERN.test(assertion)
  ) {
    throw new GatewayAgentError('INVALID_ASSERTION_SHAPE', 'Tunnel assertion is not a bounded recognized assertion token');
  }
  const encoded = assertion.slice('stv2.'.length);
  let envelopeBytes;
  try {
    envelopeBytes = Buffer.from(encoded, 'base64url');
  } catch {
    throw new GatewayAgentError('INVALID_ASSERTION_SHAPE', 'Tunnel assertion envelope is invalid');
  }
  if (
    envelopeBytes.byteLength === 0
    || envelopeBytes.byteLength > 32 * 1024
    || envelopeBytes.toString('base64url') !== encoded
  ) {
    throw new GatewayAgentError('INVALID_ASSERTION_SHAPE', 'Tunnel assertion envelope is invalid');
  }
  let envelope;
  try {
    envelope = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(envelopeBytes));
  } catch {
    throw new GatewayAgentError('INVALID_ASSERTION_SHAPE', 'Tunnel assertion envelope is invalid');
  }
  requirePlainObject(envelope, 'Tunnel assertion envelope');
  if (
    envelope.format !== 'secure-transmission.signed-envelope.v2'
    || envelope.schemaVersion !== 2
    || envelope.context !== 'tunnel_assertion'
  ) {
    throw new GatewayAgentError('INVALID_ASSERTION_SHAPE', 'Tunnel assertion envelope identity is invalid');
  }
  requirePlainObject(envelope.payload, 'Tunnel assertion envelope payload');
  // This value is intentionally untrusted. It is only used to construct the
  // broker redemption request; the broker verifies the envelope signatures and
  // every binding before authorizing.
  return {
    deviceId: requireUuid(envelope.payload.deviceId, 'Tunnel assertion deviceId'),
    applicationId: requireUuid(envelope.payload.applicationId, 'Tunnel assertion applicationId'),
  };
}
