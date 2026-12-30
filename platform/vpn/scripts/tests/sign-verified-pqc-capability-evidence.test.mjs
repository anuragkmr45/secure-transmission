import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import test from 'node:test';
import { canonicalJson, capabilityEnvelope } from '../assurance/sign-verified-pqc-capability-evidence.mjs';

function packetPathResult(overrides = {}) {
  return {
    schema_version: 1,
    generated_at_utc: '2026-08-03T19:02:15Z',
    status: 'pass_with_dco_unavailable',
    base_runtime_image_id: 'sha256:base',
    acceptance_image_id: 'sha256:acceptance',
    packet_path: { selected: 'userspace-tun', real_tun_device_exercised: true },
    cryptography: {
      tls_version: 'TLSv1.3',
      key_agreement: 'X25519MLKEM768',
      control_cipher_suite: 'TLS_AES_256_GCM_SHA384',
      data_cipher: 'AES-256-GCM',
      forced_rekey: 'pass',
      classical_only_peer_rejected: 'pass',
    },
    rekey: {
      trigger: 'timer',
      client_hybrid_negotiations_before: 1,
      client_hybrid_negotiations_after: 2,
      server_hybrid_negotiations_before: 1,
      server_hybrid_negotiations_after: 2,
      traffic_after_rekey: 'pass',
    },
    network_acceptance: {
      protected_backend_only_through_tunnel: 'pass',
      explicit_direct_route_bypass_denied: 'pass',
      exact_tuple_nftables_counters_advanced: 'pass',
      traffic_after_disconnect_denied: 'pass',
    },
    ...overrides,
  };
}

const input = {
  verifiedAt: '2026-08-03T19:03:00.000Z',
  validUntil: '2026-08-04T19:03:00.000Z',
  verifierName: 'Secure Transmission Packet-Path Independent Verifier',
  verifierKeyId: 'demo-pqc-packet-path-verifier-2026-01',
};

test('creates an exact hash-bound capability envelope that verifies canonically', () => {
  const envelope = capabilityEnvelope(packetPathResult(), 'a'.repeat(64), input);
  assert.equal(envelope.additionalKeyExchange, 'ML-KEM-768');
  assert.equal(envelope.rekeyVerified, true);
  const pair = generateKeyPairSync('ed25519');
  const signature = sign(null, Buffer.from(canonicalJson(envelope)), pair.privateKey);
  assert.equal(verify(null, Buffer.from(canonicalJson(envelope)), pair.publicKey, signature), true);
});

test('rejects incomplete, downgraded, or stale-shaped packet-path results', () => {
  assert.throws(
    () => capabilityEnvelope(packetPathResult({
      cryptography: { ...packetPathResult().cryptography, key_agreement: 'X25519' },
    }), 'a'.repeat(64), input),
    /hybrid key agreement/u,
  );
  assert.throws(
    () => capabilityEnvelope(packetPathResult({
      rekey: { ...packetPathResult().rekey, client_hybrid_negotiations_after: 1 },
    }), 'a'.repeat(64), input),
    /later hybrid negotiation/u,
  );
  assert.throws(
    () => capabilityEnvelope(packetPathResult(), 'b'.repeat(64), {
      ...input,
      validUntil: '2026-08-05T19:03:00.000Z',
    }),
    /24 hours/u,
  );
});
