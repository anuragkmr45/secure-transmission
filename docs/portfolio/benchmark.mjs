// Reproduce the case study's software-only benchmark. No files, sockets or kernel changes.
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, randomUUID, sign, verify } from 'node:crypto';
import { cpus } from 'node:os';
import { performance } from 'node:perf_hooks';
import { createGatewayPolicyEnvelope } from '../../platform/vpn/server/src/domain/gateway-policy-snapshot.ts';
import { validateKeyring, verifySignedSnapshot } from '../../platform/vpn/firewall-reconciler/src/signed-snapshot.mjs';
import { compileNftTransaction } from '../../platform/vpn/firewall-reconciler/src/nft-compiler.mjs';
import {
  decodeTunnelAssertionV2Envelope, encodeTunnelAssertionV2Envelope, issueTunnelAssertion,
  issueTunnelAssertionV2, verifyTunnelAssertion,
} from '../../platform/vpn/server/src/domain/tunnel-assertion.ts';

const warmup = 15;
const samples = 100;
const now = new Date('2026-10-24T10:00:00Z');
const at = seconds => new Date(+now + seconds * 1000).toISOString();
const gatewayId = 'gw-a';
const keyId = 'test-key';
const ed = generateKeyPairSync('ed25519');
const privateKeyPem = ed.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
const publicKeyPem = ed.publicKey.export({ format: 'pem', type: 'spki' }).toString();
const ring = validateKeyring({ schemaVersion: 1, keys: [{
  keyId, algorithm: 'Ed25519', notBefore: at(-120), notAfter: at(3600), publicKeyPem,
}] }, +now);
const options = { expectedGatewayId: gatewayId, nowMs: +now };
const config = { tableName: 'st_gateway', tunnelInterface: 'st-vpn0', protectedInterface: 'st-app0' };
const issue = tuples => createGatewayPolicyEnvelope({
  gatewayId, generation: 300, policyEpoch: 7, issuedAt: at(0), expiresAt: at(120),
  tuples, keyId, privateKeyPem,
}).envelope;
const compile = snapshot => compileNftTransaction(snapshot, config, { replaceExisting: true });

function workload(sources, withDns) {
  return Array.from({ length: sources }, (_, index) => {
    const sourceIp = '10.92.' + (20 + Math.floor(index / 254)) + '.' + (index % 254 + 1);
    const listener = { sourceIp, destinationIp: '10.250.0.10', protocol: 'tcp', destinationPort: 443 };
    const resolver = { sourceIp, destinationIp: '10.250.0.53', destinationPort: 53 };
    return withDns
      ? [listener, { ...resolver, protocol: 'udp' }, { ...resolver, protocol: 'tcp' }]
      : [listener];
  }).flat();
}

function measure(sources, withDns) {
  const tuples = workload(sources, withDns);
  const policy = issue(tuples);
  const rules = compile(verifySignedSnapshot(policy, ring, options));
  const permits = rules.match(/counter accept/g)?.length;
  assert.equal(permits, tuples.length * 2);
  assert.match(rules, /policy drop/);
  const deadline = Math.floor(Date.parse(at(120)) / 1000);
  assert.equal(rules.split('meta time < ' + deadline + ' counter accept').length - 1, permits);
  assert.doesNotMatch(rules, /forward ct state established counter accept/);
  assert.deepEqual(issue([...tuples].reverse()), policy);
  for (const override of [{ nowMs: +now + 120000 }, { expectedGatewayId: 'gw-b' }, { minimumPolicyEpoch: 8 }]) {
    assert.throws(() => verifySignedSnapshot(policy, ring, { ...options, ...override }));
  }

  const times = [];
  for (let i = -warmup; i < samples; i++) {
    const start = performance.now();
    const signed = issue(tuples);
    const verified = verifySignedSnapshot(signed, ring, options);
    const script = compile(verified);
    const elapsed = performance.now() - start;
    assert.equal(script, rules);
    if (i >= 0) times.push(elapsed);
  }
  times.sort((a, b) => a - b);
  const percentile = p => Number(times[Math.ceil(p * samples) - 1].toFixed(3));
  return {
    workload: withDns ? 'ERP + protected DNS' : 'listener only', sources,
    tuples: tuples.length, permits, signedBytes: Buffer.byteLength(JSON.stringify(policy)),
    rulesBytes: Buffer.byteLength(rules), p50ms: percentile(0.50), p95ms: percentile(0.95),
  };
}

async function measureAssertions() {
  // Use a real, ephemeral runtime ML-DSA key — never substitute a digest fixture.
  const ml = generateKeyPairSync('ml-dsa-65');
  const provider = {
    sign: input => sign(null, input.signingMaterial, ml.privateKey).toString('base64url'),
    verify: input => verify(null, input.signingMaterial, ml.publicKey, Buffer.from(input.signature, 'base64url')),
  };
  const keys = { keyId: 'wire-ed25519', privateKeyPem, publicKeyPem };
  const binding = {
    gatewayId: 'gateway-test', deviceId: randomUUID(), applicationId: randomUUID(),
    tunnelInstanceId: randomUUID(), clientNonce: randomBytes(32).toString('base64url'),
    certificateThumbprintSha256: 'a'.repeat(64), protectedNetworks: ['10.80.0.0/24'],
    protectedDnsServers: ['10.80.0.53'],
  };
  const input = {
    ...binding, userId: randomUUID(), userAuthEpoch: 1, mfaAuthTime: new Date(at(-1)),
    authenticationMethods: ['pwd', 'totp'], policyGeneration: 2, sourceZone: 'test_clients',
  };
  const legacy = await issueTunnelAssertion(input, keys, now);
  const dual = await issueTunnelAssertionV2(input, { ...keys, signedEnvelopeV2: {
    mlDsa65Provider: provider, mlDsa65KeyId: 'wire-ml-dsa-65', previousGeneration: 1,
  } }, now);
  const envelope = decodeTunnelAssertionV2Envelope(dual.token);
  const profile = { ...keys, acceptanceMode: 'ga', signedEnvelopeV2: {
    mlDsa65Provider: provider, acceptedMlDsa65KeyIds: ['wire-ml-dsa-65'], minimumGenerationExclusive: 1,
  } };
  const check = (token, expected = binding, time = now) => verifyTunnelAssertion(token, profile, expected, time);
  assert.equal((await check(dual.token)).applicationId, binding.applicationId);
  for (const [field, value] of Object.entries({
    gatewayId: 'gw-b', deviceId: randomUUID(), clientNonce: randomBytes(32).toString('base64url'),
    applicationId: randomUUID(), certificateThumbprintSha256: 'b'.repeat(64),
    tunnelInstanceId: randomUUID(), protectedDnsServers: ['10.80.0.77'],
  })) {
    await assert.rejects(check(dual.token, { ...binding, [field]: value }), { code: 'TUNNEL_ASSERTION_BINDING_MISMATCH' });
  }
  await assert.rejects(check(legacy.token), { code: 'INVALID_TUNNEL_ASSERTION' });
  await assert.rejects(check(dual.token, binding, new Date(at(140))), { code: 'INVALID_TUNNEL_ASSERTION' });
  assert.equal(envelope.signatures.length, 2);
  for (const signature of envelope.signatures) {
    await assert.rejects(check(encodeTunnelAssertionV2Envelope({ ...envelope, signatures: [signature] })),
      { code: 'INVALID_TUNNEL_ASSERTION' });
  }
  return {
    legacyBytes: Buffer.byteLength(legacy.token), dualBytes: Buffer.byteLength(dual.token),
    signatureBytes: Object.fromEntries(envelope.signatures.map(s => [s.algorithm, Buffer.from(s.signature, 'base64url').length])),
    rejectedCases: 11,
  };
}

console.log(JSON.stringify({
  runtime: { node: process.version, openssl: process.versions.openssl, cpu: cpus()[0]?.model, arch: process.arch, os: process.platform },
  warmup, samples,
  policies: [false, true].flatMap(dns => [1, 100, 300].map(count => measure(count, dns))),
  assertions: await measureAssertions(),
}, null, 2));
