import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { buildSecureTransmissionSnapshot } from '../platform/hexshield/internal/integrations/secure-transmission/snapshot.js';
import { canonicalSnapshotV2SignatureInput, payloadDigestSha256 } from '../platform/hexshield/internal/integrations/secure-transmission/signing.js';
import { validateIntegrationSnapshotV2 } from '../platform/vpn/server/src/domain/integration-adapter.ts';
import { CryptographicSnapshotVerifier } from '../platform/vpn/server/src/domain/integration-polling-worker.ts';

const applicationId = '11111111-1111-4111-8111-111111111111';
const now = '2026-08-09T12:00:00.000Z';
const removal = {
  application_id: applicationId, application_generation: 4, fqdn: 'erp.example.test',
  record_type: 'A', expected_values: ['192.0.2.10'], expected_ttl: 60,
  hexdns_change_id: 'removal-5', hexdns_source_generation: 15,
  removed_observed_at: '2026-08-09T11:58:00.000Z', retired_at: '2026-08-09T11:59:00.000Z',
  evidence_reference: 'observation-5', correlation_id: 'retire-5',
};

// Stand in for the database, not for the provider's projection or the consumer's checks.
const pool = {
  async connect() {
    return {
      async query(sql) {
        if (sql.includes('FROM secure_transmission_provider_state')) return { rows: [{ source_generation: 9 }] };
        if (sql.includes('FROM applications')) return { rows: [{ id: applicationId, status: 'RETIRED' }] };
        if (sql.includes('FROM secure_transmission_application_tombstones')) return { rows: [removal] };
        if (/^(BEGIN|COMMIT|ROLLBACK)|FROM (applications|certificate_versions|application_activation_events|xds_sds_resource_state)\b/.test(sql)) {
          return { rows: [] };
        }
        throw new Error('Unexpected snapshot query');
      },
      release() {},
    };
  },
};

test('VPN validates HexShield’s serialized retirement projection and rejects changed evidence', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const keyId = 'test-only-signing-key';
  const reader = {
    allowedSites: ['lab'], allowedEnvironments: ['test'],
    allowedApplicationIds: [applicationId], allowedTenants: ['finance'],
  };
  const result = await buildSecureTransmissionSnapshot(pool, {
    reader, schemaVersion: 2, afterGeneration: 8, now: () => new Date(now),
    signer: {
      signEnvelopeV2(body, signedAt) {
        return {
          keyId, signedAt, algorithm: 'Ed25519', digestSha256: body.payloadDigestSha256,
          value: sign(null, Buffer.from(canonicalSnapshotV2SignatureInput(body)), privateKey).toString('base64url'),
        };
      },
    },
  });
  assert.equal(result.statusCode, 200);
  const snapshot = JSON.parse(result.encoded);
  const endpoint = {
    allowedSigningKeyIds: [keyId], allowedAlgorithms: ['Ed25519'], requireCryptographicSignature: true,
    signingPublicKeys: { [keyId]: publicKey.export({ type: 'spki', format: 'pem' }) },
    expectedProjectionScopeSha256: payloadDigestSha256({
      sites: ['lab'], environments: ['test'], applicationIds: [applicationId], tenants: ['finance'], zones: [],
    }),
  };
  const verifier = new CryptographicSnapshotVerifier();
  validateIntegrationSnapshotV2(snapshot);
  verifier.verify({ snapshot, endpoint });
  assert.deepEqual(snapshot.data.applications, []);
  assert.equal(snapshot.data.tombstones.length, 1);
  assert.equal(snapshot.data.tombstones[0].applicationId, applicationId);
  assert.equal(snapshot.data.tombstones[0].hexdnsSourceGeneration, 15);
  assert.throws(() => verifier.verify({ endpoint, snapshot: { ...snapshot, sourceGeneration: 10 } }),
    { code: 'INTEGRATION_POLL_SIGNATURE_INVALID' });
  assert.throws(() => verifier.verify({ snapshot, endpoint: { ...endpoint, expectedProjectionScopeSha256: '0'.repeat(64) } }),
    { code: 'INTEGRATION_POLL_PROJECTION_SCOPE_MISMATCH' });
});
