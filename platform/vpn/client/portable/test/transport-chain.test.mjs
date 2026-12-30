import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { loadClientIdentity, NodeTransport } from '../src/transport.mjs';

const pair = () => generateKeyPairSync('rsa', { modulusLength: 2048 });
let serial = 0;
const rootKey = pair(); const intermediateKey = pair(); const leafKey = pair(); const serverKey = pair(); const otherKey = pair();
const root = certificate({ name: 'Fixture root', key: rootKey, issuer: 'Fixture root', signer: rootKey.privateKey, ca: true });
const intermediate = certificate({ name: 'Fixture intermediate', key: intermediateKey, issuer: 'Fixture root', signer: rootKey.privateKey, ca: true });
const leaf = certificate({ name: 'Fixture device', key: leafKey, issuer: 'Fixture intermediate', signer: intermediateKey.privateKey });
const serverCertificate = certificate({ name: 'localhost', key: serverKey, issuer: 'Fixture root', signer: rootKey.privateKey, server: true });
const otherRoot = certificate({ name: 'Other root', key: otherKey, issuer: 'Other root', signer: otherKey.privateKey, ca: true });
const privatePem = (key) => key.privateKey.export({ format: 'pem', type: 'pkcs8' });

async function fixture(operation) {
  // Canonicalize macOS /var -> /private/var before creating protected inputs.
  const parent = await realpath(tmpdir()); const directory = await mkdtemp(join(parent, 'st-mtls-chain-'));
  const credential = { certificatePath: join(directory, 'device.pem'), privateKeyPath: join(directory, 'device-key.pem'), caPath: join(directory, 'device-chain.pem') };
  const config = { acceptanceMode: true, caPath: join(directory, 'site-root.pem'), deviceCaPath: join(directory, 'device-root.pem'), requestTimeoutMs: 3000 };
  const save = async (path, value) => writeFile(path, value, { mode: 0o600 });
  try {
    await Promise.all([save(credential.certificatePath, leaf), save(credential.privateKeyPath, privatePem(leafKey)),
      save(credential.caPath, intermediate + root), save(config.caPath, root), save(config.deviceCaPath, root)]);
    await operation({ directory, credential, config, save });
  } finally { await rm(directory, { recursive: true, force: true }); }
}

test('real HTTPS mTLS succeeds with intermediate device issuer while server trusts only root', async () => {
  await fixture(async ({ config, credential }) => {
    let requests = 0;
    const server = createServer({ key: privatePem(serverKey), cert: serverCertificate, ca: root,
      requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.2' }, (request, response) => {
      requests++; assert.equal(request.socket.authorized, true);
      const peer = request.socket.getPeerCertificate(true);
      assert.equal(peer.subject.CN, 'Fixture device');
      assert.equal(peer.issuerCertificate.subject.CN, 'Fixture intermediate');
      response.writeHead(200, { 'content-type': 'application/json' }); response.end('{"authenticated":true}');
    });
    server.on('tlsClientError', () => {});
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    try {
      const origin = `https://localhost:${server.address().port}`;
      Object.assign(config, { brokerOrigin: origin, enrollmentOrigin: origin, tlsHosts: { localhost: '127.0.0.1' },
        oidc: { issuer: origin, authorizationEndpoint: origin, tokenEndpoint: origin, jwksUri: origin }, gateways: [] });
      const options = await loadClientIdentity(config, credential);
      const transmitted = options.cert.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/gu);
      assert.equal(transmitted.length, 2, 'the root must not be sent in the client certificate message');
      assert.ok(new X509Certificate(transmitted[0]).raw.equals(new X509Certificate(leaf).raw));
      assert.ok(new X509Certificate(transmitted[1]).raw.equals(new X509Certificate(intermediate).raw));
      const response = await new NodeTransport(config, credential).request({ url: `${origin}/mtls`, clientCertificate: true });
      assert.equal(response.status, 200); assert.deepEqual(response.body, { authenticated: true }); assert.equal(requests, 1);
    } finally {
      server.closeAllConnections(); await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    }
  });
});

test('a root-issued leaf sends only that leaf without duplicating its trust anchor', async () => {
  await fixture(async ({ config, credential, save }) => {
    const direct = certificate({ name: 'Fixture direct device', key: leafKey, issuer: 'Fixture root', signer: rootKey.privateKey });
    await save(credential.certificatePath, direct); await save(credential.caPath, root);
    assert.equal((await loadClientIdentity(config, credential)).cert, new X509Certificate(direct).toString());
  });
});

test('wrong stored chain cannot initiate a connection to the real mTLS endpoint', async () => {
  await fixture(async ({ config, credential, save }) => {
    let connections = 0;
    const server = createServer({ key: privatePem(serverKey), cert: serverCertificate, ca: root,
      requestCert: true, rejectUnauthorized: true }, (_request, response) => response.end('unexpected request'));
    server.on('connection', () => connections++);
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    try {
      const origin = `https://localhost:${server.address().port}`;
      Object.assign(config, { brokerOrigin: origin, enrollmentOrigin: origin, tlsHosts: { localhost: '127.0.0.1' },
        oidc: { issuer: origin, authorizationEndpoint: origin, tokenEndpoint: origin, jwksUri: origin }, gateways: [] });
      await save(credential.caPath, otherRoot);
      await assert.rejects(() => new NodeTransport(config, credential).request({ url: `${origin}/mtls`, clientCertificate: true }),
        (error) => error.code === 'DEVICE_CERTIFICATE_CHAIN_INVALID');
      assert.equal(connections, 0);
    } finally { server.closeAllConnections(); await new Promise((resolve) => server.close(resolve)); }
  });
});

for (const [name, change, expected] of [
  ['wrong commissioned root', async ({ config, save }) => save(config.deviceCaPath, otherRoot), 'DEVICE_CERTIFICATE_CHAIN_INVALID'],
  ['missing intermediate', async ({ credential, save }) => save(credential.caPath, root), 'DEVICE_CERTIFICATE_CHAIN_INVALID'],
  ['wrong issuer signature', async ({ credential, save }) => save(credential.caPath, certificate({ name: 'Fixture intermediate', key: otherKey,
    issuer: 'Fixture root', signer: rootKey.privateKey, ca: true }) + root), 'DEVICE_CERTIFICATE_CHAIN_INVALID'],
  ['wrong issuer distinguished name', async ({ credential, save }) => save(credential.caPath, certificate({ name: 'Different intermediate', key: intermediateKey,
    issuer: 'Fixture root', signer: rootKey.privateKey, ca: true }) + root), 'DEVICE_CERTIFICATE_CHAIN_INVALID'],
  ['reversed issuer order', async ({ credential, save }) => save(credential.caPath, root + intermediate), 'DEVICE_CERTIFICATE_CHAIN_INVALID'],
  ['duplicate issuer', async ({ credential, save }) => save(credential.caPath, intermediate + intermediate + root), 'DEVICE_CERTIFICATE_CHAIN_INVALID'],
  ['non-CA issuer', async ({ credential, save }) => save(credential.caPath, certificate({ name: 'Fixture intermediate', key: intermediateKey,
    issuer: 'Fixture root', signer: rootKey.privateKey }) + root), 'DEVICE_CERTIFICATE_CHAIN_INVALID'],
  ['expired intermediate', async ({ credential, save }) => save(credential.caPath, certificate({ name: 'Fixture intermediate', key: intermediateKey,
    issuer: 'Fixture root', signer: rootKey.privateKey, ca: true, validFrom: Date.now() - 120000, validTo: Date.now() - 60000 }) + root), 'DEVICE_CERTIFICATE_EXPIRED'],
  ['future leaf', async ({ credential, save }) => save(credential.certificatePath, certificate({ name: 'Fixture device', key: leafKey,
    issuer: 'Fixture intermediate', signer: intermediateKey.privateKey, validFrom: Date.now() + 60000, validTo: Date.now() + 120000 })), 'DEVICE_CERTIFICATE_EXPIRED'],
  ['unrelated private key', async ({ credential, save }) => save(credential.privateKeyPath, privatePem(otherKey)), 'DEVICE_KEY_MISMATCH'],
  ['malformed private key', async ({ credential, save }) => save(credential.privateKeyPath, 'malformed fixture key, never log this value'), 'DEVICE_CERTIFICATE_INVALID'],
  ['server-only leaf usage', async ({ credential, save }) => save(credential.certificatePath, certificate({ name: 'localhost', key: leafKey,
    issuer: 'Fixture intermediate', signer: intermediateKey.privateKey, server: true })), 'DEVICE_CERTIFICATE_INVALID'],
  ['trailing PEM content', async ({ credential, save }) => save(credential.caPath, intermediate + root + 'unexpected trailing data'), 'DEVICE_CERTIFICATE_INVALID'],
  ['multiple leaf certificates', async ({ credential, save }) => save(credential.certificatePath, leaf + intermediate), 'DEVICE_CERTIFICATE_INVALID'],
]) {
  test(`persisted mTLS identity rejects ${name} before initiating a network request`, async () => {
    await fixture(async (context) => {
      await change(context);
      await assert.rejects(() => loadClientIdentity(context.config, context.credential), (error) => error.code === expected);
    });
  });
}

// Test-only DER uses Node's crypto implementation. No certificate toolchain or
// installed test dependency is required, and all keys remain ephemeral fixtures.
function der(tag, ...parts) {
  const bytes = Buffer.concat(parts.map((part) => Buffer.isBuffer(part) ? part : Buffer.from(part)));
  const encoded = []; let remaining = bytes.length;
  while (remaining) { encoded.unshift(remaining & 255); remaining >>>= 8; }
  const length = bytes.length < 128 ? Buffer.from([bytes.length]) : Buffer.from([0x80 | encoded.length, ...encoded]);
  return Buffer.concat([Buffer.from([tag]), length, bytes]);
}
function sequence(...parts) { return der(0x30, ...parts); }
function oid(hex) { return der(0x06, Buffer.from(hex, 'hex')); }
function algorithm() { return sequence(oid('2a864886f70d01010b'), der(0x05)); }
function name(value) { return sequence(der(0x31, sequence(oid('550403'), der(0x0c, Buffer.from(value))))); }
function extension(id, value, critical = false) { return sequence(oid(id), ...(critical ? [der(0x01, Buffer.from([255]))] : []), der(0x04, value)); }
function certificate({ name: commonName, key, issuer, signer, ca = false, server = false,
  validFrom = Date.now() - 60000, validTo = Date.now() + 3600000 }) {
  const time = (milliseconds) => der(0x18, Buffer.from(new Date(Math.floor(milliseconds / 1000) * 1000).toISOString().replaceAll(/[-:T]/gu, '').replace('.000', '')));
  const extensions = [extension('551d13', ca ? sequence(der(0x01, Buffer.from([255]))) : sequence(), true),
    extension('551d0f', ca ? der(0x03, Buffer.from([1, 6])) : der(0x03, Buffer.from([5, 0xa0])), true)];
  if (!ca) extensions.push(extension('551d25', sequence(oid(server ? '2b06010505070301' : '2b06010505070302'))));
  if (server) extensions.push(extension('551d11', sequence(der(0x82, Buffer.from('localhost')))));
  const tbs = sequence(der(0xa0, der(0x02, Buffer.from([2]))), der(0x02, Buffer.from([++serial])), algorithm(), name(issuer),
    sequence(time(validFrom), time(validTo)), name(commonName), key.publicKey.export({ type: 'spki', format: 'der' }), der(0xa3, sequence(...extensions)));
  const signed = sequence(tbs, algorithm(), der(0x03, Buffer.from([0]), sign('sha256', tbs, signer)));
  return `-----BEGIN CERTIFICATE-----\n${signed.toString('base64').match(/.{1,64}/gu).join('\n')}\n-----END CERTIFICATE-----\n`;
}
