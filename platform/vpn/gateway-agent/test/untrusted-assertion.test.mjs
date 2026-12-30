import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  applicationIdFromUntrustedAssertion,
  deviceIdFromUntrustedAssertion,
} from '../src/untrusted-jwt.mjs';
import { redactForLog } from '../src/secure-logger.mjs';

const DEVICE_ID = '33333333-3333-4333-8333-333333333333';
const APPLICATION_ID = '55555555-5555-4555-8555-555555555555';

test('extracts device identity from an untrusted SignedEnvelopeV2 tunnel assertion shape', () => {
  const token = signedEnvelopeV2Token();

  assert.ok(Buffer.byteLength(token) > 4096, 'A real ML-DSA-65 signature must cross the former 4 KiB limit.');
  assert.equal(deviceIdFromUntrustedAssertion(token), DEVICE_ID);
  assert.equal(applicationIdFromUntrustedAssertion(token), APPLICATION_ID);
});

test('rejects malformed SignedEnvelopeV2 tunnel assertion shapes before broker redemption', () => {
  const token = signedEnvelopeV2Token();
  const encoded = token.slice('stv2.'.length);
  const envelope = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));

  assert.throws(
    () => deviceIdFromUntrustedAssertion(signedEnvelopeV2Token({ context: 'policy' })),
    /identity is invalid/u,
  );
  assert.throws(() => deviceIdFromUntrustedAssertion(`stv2.${'A'.repeat(32 * 1024)}`), /bounded recognized assertion/u);
  assert.throws(
    () => deviceIdFromUntrustedAssertion(signedEnvelopeV2Token({
      payload: { ...envelope.payload, deviceId: 'not-a-device-id' },
    })),
    /canonical UUID/u,
  );
});

test('redacts SignedEnvelopeV2 tunnel assertions even when they appear outside assertion fields', () => {
  const token = signedEnvelopeV2Token();

  const redacted = redactForLog({ message: `broker rejected ${token}` });

  assert.equal(redacted.message, 'broker rejected [REDACTED]');
});

function signedEnvelopeV2Token(overrides = {}) {
  const envelope = {
    context: 'tunnel_assertion',
    format: 'secure-transmission.signed-envelope.v2',
    generation: 42,
    issuedAt: '2026-07-23T12:00:00.000Z',
    payload: {
      assertionId: '11111111-1111-4111-8111-111111111111',
      deviceId: DEVICE_ID,
      applicationId: APPLICATION_ID,
      padding: 'x'.repeat(300),
    },
    payloadDigestSha256: 'ab'.repeat(32),
    previousGeneration: 41,
    schemaVersion: 2,
    signatures: [
      {
        algorithm: 'Ed25519',
        keyId: 'tunnel-assertion-a',
        signature: Buffer.alloc(64, 1).toString('base64url'),
      },
      {
        algorithm: 'ML-DSA-65',
        keyId: 'tunnel-assertion-ml-dsa-a',
        signature: Buffer.alloc(3309, 2).toString('base64url'),
      },
    ],
    ...overrides,
  };
  return `stv2.${Buffer.from(canonicalJson(envelope), 'utf8').toString('base64url')}`;
}

function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') return String(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
    .join(',')}}`;
}
