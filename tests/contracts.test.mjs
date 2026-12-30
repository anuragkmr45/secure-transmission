import assert from 'node:assert/strict';
import { verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
  canonicalSnapshotV2SignatureInput, payloadDigestSha256,
} from '../platform/hexshield/internal/integrations/secure-transmission/signing.js';
import {
  HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION,
  HEXDNS_APPLICATION_RECORDS_REQUIRED_METHODS,
} from '../platform/hexshield/internal/integrations/hexdns/application-records.js';

const read = path => readFileSync(new URL('../platform/' + path, import.meta.url), 'utf8');
const vpnFixtures = 'vpn/server/contracts/integrations/fixtures/';
const envelope = JSON.parse(read(vpnFixtures + 'hexshield-snapshot.v2.json'));
const publicKey = read(vpnFixtures + 'hexshield-fixture-v2-public.pem');
const authentic = input => verify(null, Buffer.from(canonicalSnapshotV2SignatureInput(input)),
  publicKey, Buffer.from(input.signature.value, 'base64url'));

test('HexShield canonical bytes verify the VPN v2 fixture against its public key', () => {
  assert.equal(envelope.source, 'hexshield');
  assert.equal(envelope.schemaVersion, 2);
  assert.equal(payloadDigestSha256(envelope.data), envelope.payloadDigestSha256);
  assert.ok(authentic(envelope));
});

test('Changing generation, lifetime, tenant or content invalidates the fixture signature', () => {
  const data = { applications: [], tombstones: [] };
  for (const change of [
    { sourceGeneration: envelope.sourceGeneration + 1 },
    { validUntil: null },
    { projectionScope: { ...envelope.projectionScope, tenants: ['other'] } },
    { data, payloadDigestSha256: payloadDigestSha256(data) },
  ]) assert.equal(authentic({ ...envelope, ...change }), false);
});

test('HexDNS advertises the operations HexShield requires for publication', () => {
  const api = JSON.parse(read('hexdns/contracts/hexdns-hexshield/v1/fixtures/hexshield-capabilities-response.json'));
  assert.equal(api.contractVersion, HEXDNS_APPLICATION_RECORDS_CONTRACT_VERSION);
  for (const method of HEXDNS_APPLICATION_RECORDS_REQUIRED_METHODS) {
    assert.ok(api.operations.includes(method), method);
  }
  assert.equal(api.applicationRecord.broadZoneAdministration, false);
  assert.equal(api.applicationRecord.completeRRSetRequired, true);
  assert.equal(api.truthModel.requestAccepted, 'desired_state_recorded');
  assert.ok(api.truthModel.requestAcceptedDoesNotMean.includes('authoritative_dns_live'));
});
