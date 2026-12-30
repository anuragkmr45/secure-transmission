import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import test from 'node:test';
import { parseArgs } from '../bin/secure-transmission.mjs';
import { verifyAssertion } from '../src/assertion.mjs';
import { ipv4InCidr, validateCatalog } from '../src/client.mjs';
import { validateConfig } from '../src/config.mjs';
import { receiveAuthorizationCode, validateTokenPair, verifyCompactJwt } from '../src/oidc.mjs';
import { base64url, parseJson } from '../src/security.mjs';
import { canonicalJson, createSignedEnvelopeV2 } from '../../../shared/signed-envelope-v2.mjs';

const configuration = JSON.parse(await readFile(new URL('../config/client.example.json', import.meta.url), 'utf8'));
const subject = '11111111-1111-4111-8111-111111111111';
const deviceId = configuration.deviceId;
const applicationId = '22222222-2222-4222-8222-222222222222';
const instanceId = '33333333-3333-4333-8333-333333333333';
const now = Math.floor(Date.now() / 1000);
const pair = generateKeyPairSync('ed25519');
const publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' });
let realMlDsa;
try { realMlDsa = generateKeyPairSync('ml-dsa-65'); } catch {}
const jwk = { ...pair.publicKey.export({ format: 'jwk' }), kid: 'issuer-key', use: 'sig', alg: 'EdDSA' };
function token(claims, header = { alg: 'EdDSA', kid: 'issuer-key', typ: 'JWT' }) {
  const data = [header, claims].map((value) => Buffer.from(JSON.stringify(value)).toString('base64url')).join('.');
  return `${data}.${sign(null, Buffer.from(data), pair.privateKey).toString('base64url')}`;
}
function claims(audience) { return { iss: configuration.oidc.issuer, sub: subject, aud: audience, iat: now, exp: now + 300, auth_time: now - 1, amr: ['pwd', 'totp'], nonce: 'nonce' }; }
function tokens(idPatch = {}, accessPatch = {}) {
  return { id_token: token({ ...claims(configuration.oidc.idTokenAudience), ...idPatch }),
    access_token: token({ ...claims(configuration.oidc.accessTokenAudience), ...accessPatch }) };
}

test('strict JSON rejects duplicate escaped keys, reserved keys, invalid whitespace and nesting', () => {
  assert.deepEqual(parseJson('{"a":[true,false,null,1.5,"x"]}'), { a: [true, false, null, 1.5, 'x'] });
  for (const input of ['{"a":1,"\\u0061":2}', '{"__proto__":{}}', '\u00a0{}', '[1,]', '{"a":1} trailing', '1e999', '['.repeat(34) + ']'.repeat(34)]) assert.throws(() => parseJson(input));
});
test('base64url accepts one canonical spelling and bounds decoded size', () => {
  assert.equal(base64url('_w').toString('hex'), 'ff');
  for (const value of ['_x', '_w==', '_w\n', '']) assert.throws(() => base64url(value));
  assert.throws(() => base64url('_w', 2));
});
test('configuration closes unknown fields, duplicate endpoints, invalid callbacks and missing Linux UIDs', () => {
  assert.equal(validateConfig(configuration).platform, 'linux');
  for (const mutate of [
    (value) => { value.unreviewed = true; },
    (value) => { value.gateways.push(value.gateways[0]); },
    (value) => { value.oidc.callbackPort = 80; },
    (value) => { delete value.native.resolverUid; },
    (value) => { value.brokerOrigin = 'http://broker.test'; },
    (value) => { value.assertionTrust.mode = 'ga'; },
  ]) { const input = structuredClone(configuration); mutate(input); assert.throws(() => validateConfig(input)); }
});
test('CLI rejects duplicate flags, command-inapplicable secrets and missing application IDs', () => {
  assert.equal(parseArgs(['--config', '/etc/client.json', 'connect', '--application-id', applicationId]).applicationId, applicationId);
  for (const args of [['status'], ['--config', 'a', '--config', 'b', 'status'], ['--config', 'a', 'status', '--bootstrap-file', 'secret'], ['--config', 'a', 'connect']]) assert.throws(() => parseArgs(args));
});
test('OIDC accepts an exact signed token pair with explicit current MFA', () => {
  const result = validateTokenPair(tokens(), { keys: [jwk] }, configuration.oidc, 'nonce');
  assert.equal(result.subject, subject);
});
for (const [name, idPatch, accessPatch] of [
  ['missing authentication time', { auth_time: undefined }, {}],
  ['fresh issue time with stale MFA', { auth_time: now - 3600 }, { auth_time: now - 3600 }],
  ['mismatched authentication time', {}, { auth_time: now - 2 }],
  ['wrong issuer', { iss: 'https://other.test' }, {}],
  ['wrong audience', { aud: 'other-client' }, {}],
  ['wrong nonce', { nonce: 'other-login' }, {}],
  ['expired access token', {}, { exp: now - 1 }],
  ['no approved MFA', { amr: ['pwd'] }, { amr: ['pwd'] }],
  ['ambiguous authorized party', { aud: [configuration.oidc.idTokenAudience, 'another'] }, {}],
  ['different users', {}, { sub: deviceId }],
  ['MFA delimiter collision', { amr: ['totp', 'x|y'] }, { amr: ['totp', 'x', 'y'] }],
]) test(`OIDC rejects ${name}`, () => assert.throws(() => validateTokenPair(tokens(idPatch, accessPatch), { keys: [jwk] }, configuration.oidc, 'nonce')));
test('JWT rejects unsigned/unknown algorithms, header key URLs and ambiguous signers', () => {
  for (const header of [{ alg: 'none', kid: jwk.kid }, { alg: 'HS256', kid: jwk.kid }, { alg: 'EdDSA', kid: jwk.kid, jku: 'https://attacker.test/key' }]) assert.throws(() => verifyCompactJwt(token(claims('aud'), header), { keys: [jwk] }));
  assert.throws(() => verifyCompactJwt(token(claims('aud')), { keys: [jwk, jwk] }));
});
test('OIDC loopback callback survives a Unicode state attack and then accepts the exact login', async () => {
  const reservation = createServer(); await new Promise((resolve) => reservation.listen(0, '127.0.0.1', resolve));
  const port = reservation.address().port; await new Promise((resolve) => reservation.close(resolve));
  const state = 'A'.repeat(43); let checked;
  const pending = receiveAuthorizationCode({ port, state, timeoutMs: 5000, displayUrl: () => {
    checked = (async () => {
      const invalid = await fetch(`http://127.0.0.1:${port}/callback?state=${encodeURIComponent('é'.repeat(43))}&code=wrong`);
      assert.equal(invalid.status, 403);
      const valid = await fetch(`http://127.0.0.1:${port}/callback?state=${state}&code=authorized-code`);
      assert.equal(valid.status, 200);
    })();
  } });
  assert.equal(await pending, 'authorized-code'); await checked;
});
test('IPv4 protected scope rejects malformed addresses, noncanonical networks and outside applications', () => {
  assert.equal(ipv4InCidr('10.80.0.100', '10.80.0.0/24'), true);
  for (const [address, network] of [['10.81.0.100', '10.80.0.0/24'], ['10.80.0.100', '10.80.0.1/24'], ['010.80.0.100', '10.80.0.0/24'], ['999.1.1.1', '0.0.0.0/0']]) assert.equal(ipv4InCidr(address, network), false);
});
test('catalog rejects duplicated app identities and launch endpoint substitution', () => {
  const entry = { applicationId, vip: '10.80.0.100', protocol: 'tcp', port: 443, fqdn: 'erp.campus.test', launchUri: 'https://erp.campus.test/', policyGeneration: 1, firewallGeneration: 1, state: 'available' };
  const catalog = { schemaVersion: 1, deviceContext: 'certificate', generatedAt: new Date().toISOString(), items: [entry] };
  assert.equal(validateCatalog(catalog, applicationId), entry);
  assert.throws(() => validateCatalog({ ...catalog, items: [entry, entry] }));
  assert.throws(() => validateCatalog({ ...catalog, items: [{ ...entry, launchUri: 'https://other.test/' }] }));
});
test('signed assertion validates exact attempt binding and rejects policy rollback and signing downgrade', async () => {
  const nonce = Buffer.alloc(32, 7).toString('base64url');
  const payload = { iss: 'secure-transmission-session-broker', sub: subject, aud: 'gateway-01', jti: instanceId,
    iat: now, nbf: now, exp: now + 120, device_id: deviceId, application_id: applicationId,
    tunnel_instance_id: instanceId, certificate_thumbprint_sha256: 'a'.repeat(64), client_nonce_sha256: createHash('sha256').update(Buffer.from(nonce, 'base64url')).digest('base64url'),
    policy_generation: 2, protected_networks: ['10.80.0.0/24'], protected_dns_servers: ['10.80.0.53'] };
  const response = { assertion: token(payload, { alg: 'EdDSA', kid: 'broker-key', typ: 'st+tunnel-assertion' }), assertion_id: instanceId,
    device_id: deviceId, application_id: applicationId, gateway_id: 'gateway-01', policy_generation: 2,
    expires_at: new Date((now + 120) * 1000).toISOString(), protected_networks: payload.protected_networks, protected_dns_servers: payload.protected_dns_servers };
  const binding = { userId: subject, deviceId, applicationId, gatewayId: 'gateway-01', tunnelInstanceId: instanceId, clientNonce: nonce,
    certificateThumbprintSha256: 'a'.repeat(64), dnsServers: ['10.80.0.53'], minimumGeneration: 1 };
  const trust = { mode: 'migration', ed25519KeyId: 'broker-key', publicKeyPem };
  assert.equal((await verifyAssertion(response, binding, trust)).generation, 2);
  await assert.rejects(verifyAssertion(response, { ...binding, tunnelInstanceId: applicationId }, trust), { code: 'ASSERTION_BINDING_REJECTED' });
  await assert.rejects(verifyAssertion(response, { ...binding, minimumGeneration: 3 }, trust), { code: 'ASSERTION_ROLLBACK_REJECTED' });
  await assert.rejects(verifyAssertion(response, binding, { ...trust, mode: 'ga' }), { code: 'ASSERTION_DOWNGRADE_REJECTED' });
});

test('GA verifies a real ML-DSA-65 assertion larger than the obsolete 4 KiB bound', { skip: !realMlDsa && 'This runtime has no native ML-DSA-65; GA target verification remains required.' }, async () => {
  const mlDsa = realMlDsa; const nonce = Buffer.alloc(32, 5).toString('base64url');
  const payload = { schemaVersion: 1, issuer: 'secure-transmission-session-broker', assertionId: instanceId,
    userId: subject, deviceId, applicationId, gatewayId: 'gateway-01', tunnelInstanceId: instanceId,
    certificateThumbprintSha256: 'a'.repeat(64), clientNonceSha256: createHash('sha256').update(Buffer.from(nonce, 'base64url')).digest('base64url'),
    policyGeneration: 2, issuedAt: new Date(now * 1000).toISOString(), notBefore: new Date(now * 1000).toISOString(), expiresAt: new Date((now + 120) * 1000).toISOString(),
    protectedNetworks: ['10.80.0.0/24'], protectedDnsServers: ['10.80.0.53'] };
  const envelope = createSignedEnvelopeV2({ context: 'tunnel_assertion', generation: 2, issuedAt: payload.issuedAt, payload,
    ed25519: { keyId: 'broker-key', privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }) },
    mlDsa65: { keyId: 'ml-dsa-key', provider: { sign: ({ signingMaterial }) => sign(null, signingMaterial, mlDsa.privateKey).toString('base64url') } } });
  const response = { assertion: `stv2.${Buffer.from(canonicalJson(envelope)).toString('base64url')}`, assertion_id: instanceId,
    device_id: deviceId, application_id: applicationId, gateway_id: 'gateway-01', policy_generation: 2,
    expires_at: payload.expiresAt, protected_networks: payload.protectedNetworks, protected_dns_servers: payload.protectedDnsServers };
  assert.ok(response.assertion.length > 4096 && response.assertion.length < 32768);
  const binding = { userId: subject, deviceId, applicationId, gatewayId: 'gateway-01', tunnelInstanceId: instanceId,
    clientNonce: nonce, certificateThumbprintSha256: 'a'.repeat(64), dnsServers: payload.protectedDnsServers, minimumGeneration: 1 };
  const trust = { mode: 'ga', ed25519KeyId: 'broker-key', publicKeyPem,
    mlDsa65KeyId: 'ml-dsa-key', mlDsa65PublicKeyPem: mlDsa.publicKey.export({ type: 'spki', format: 'pem' }) };
  assert.equal((await verifyAssertion(response, binding, trust)).generation, 2);
  envelope.signatures[1].signature = Buffer.alloc(3309).toString('base64url');
  await assert.rejects(verifyAssertion({ ...response, assertion: `stv2.${Buffer.from(canonicalJson(envelope)).toString('base64url')}` }, binding, trust));
});
