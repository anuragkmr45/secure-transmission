import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SessionBrokerClient } from '../platform/vpn/gateway-agent/src/broker-client.mjs';
import { PolicyAcknowledgementReader, validateApplyAcknowledgementKeyring } from '../platform/vpn/gateway-agent/src/policy-acknowledgement.mjs';
import { ApplyAcknowledgementPublisher, FirewallReconciler, StateStore, validateKeyring } from '../platform/vpn/firewall-reconciler/src/index.mjs';
import { nowMs } from './erp-providers.mjs';

const gatewayId = 'gateway-rack-a-01';
const keys = (keyId, publicKeyPem) => ({ schemaVersion: 1, keys: [{
  keyId, publicKeyPem, algorithm: 'Ed25519',
  notBefore: '2026-01-01T00:00:00.000Z', notAfter: '2027-01-01T00:00:00.000Z',
}] });

export async function verifyErpPolicy(app, deps, erp) {
  const { gatewayHeaders, deviceId, thumbprint, tunnelIp, tunnelInstanceId, issue } =
    await import('../platform/vpn/server/test/tunnel-harness.ts');
  const clientNonce = randomBytes(32).toString('base64url');
  const issued = await issue(app, true, undefined, clientNonce);
  assert.equal(issued.statusCode, 200);
  const client = new SessionBrokerClient({
    gatewayId, clock: () => new Date(nowMs),
    requestJson: async (method, path, payload, options) => {
      const response = await app.inject({ method, url: '/api/v1' + path, headers: gatewayHeaders, payload });
      assert.equal(response.statusCode, 200);
      return options?.returnMetadata
        ? { value: response.json(), statusCode: response.statusCode, etag: response.headers.etag }
        : response.json();
    },
  });
  const session = await client.redeem({
    assertion: issued.json().assertion, applicationId: erp.id, certificateThumbprint: thumbprint,
    deviceId, tunnelInstanceId, tunnelIp, clientNonce,
  });
  assert.ok(session.sessionId);
  const policy = await client.gatewayPolicy();
  assert.ok(policy.policyEpoch >= session.requiredPolicy.minimumEpoch);
  const directory = await mkdtemp(join(tmpdir(), 'erp-policy-'));
  try {
    const { keyId, publicKeyPem } = deps.config.tunnelBroker.firewallSigning;
    const ack = generateKeyPairSync('ed25519');
    const acknowledgementFile = join(directory, 'ack.json');
    const acknowledgementPublisher = new ApplyAcknowledgementPublisher({
      gatewayId, acknowledgementFile, keyId: 'ack-test',
      privateKeyPem: ack.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
    let installed;
    const reconciler = new FirewallReconciler({
      gatewayId, clock: () => nowMs, keyring: validateKeyring(keys(keyId, publicKeyPem), nowMs),
      stateStore: new StateStore({ directory, gatewayId }), acknowledgementPublisher,
      nftables: {
        async prepare(candidate) { return candidate; },
        async applyPrepared(candidate) { installed = candidate; },
        async applySnapshot(candidate) { installed = candidate; },
      },
      conntrack: { async deleteTuple() { return { deleted: true }; } },
    });
    await reconciler.reconcile(policy.envelope);
    const { applicationIp, applicationPort, dnsIp } = session.requiredPolicy;
    assert.deepEqual(installed.tuples.map(t =>
      [t.sourceIp, t.destinationIp, t.protocol, t.destinationPort]).sort(), [
      [tunnelIp, applicationIp, 'tcp', applicationPort],
      [tunnelIp, dnsIp, 'tcp', 53], [tunnelIp, dnsIp, 'udp', 53],
    ].sort());
    const reader = new PolicyAcknowledgementReader({
      gatewayId, acknowledgementFile, maximumStalenessMs: 30000, futureClockSkewMs: 0,
      keyring: validateApplyAcknowledgementKeyring(keys('ack-test',
        ack.publicKey.export({ type: 'spki', format: 'pem' }).toString())),
    });
    // Test wire verification only. Root ownership and kernel enforcement need Linux.
    const raw = await readFile(acknowledgementFile, 'utf8');
    const binding = { ...policy, nowMs };
    const ackStatus = reader.verifySignedContents(raw, binding).status;
    assert.equal(ackStatus, 'applied');
    assert.throws(() => reader.verifySignedContents(raw, { ...binding, policyEpoch: policy.policyEpoch + 1 }));
    assert.throws(() => reader.verifySignedContents(raw, { ...binding, nowMs: nowMs + 30001 }));
    return { issued: issued.statusCode, tuples: installed.tuples.length, signedAck: ackStatus };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}
