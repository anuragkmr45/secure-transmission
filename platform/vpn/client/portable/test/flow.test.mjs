import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { lstat, mkdir, mkdtemp, readFile, rm, rmdir, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { PortableClient } from '../src/client.mjs';
import { writePrivateJson } from '../src/security.mjs';

const DEVICE = '11111111-1111-4111-8111-111111111111';
const USER = '22222222-2222-4222-8222-222222222222';
const APP = '33333333-3333-4333-8333-333333333333';
const OTHER_APP = '44444444-4444-4444-8444-444444444444';
const ASSERTION = '55555555-5555-4555-8555-555555555555';
const IKE = `st-${DEVICE.replaceAll('-', '')}-aaaaaaaaaaaaaaaaaaaaaaaaae`;
const { privateKey: signer, publicKey } = generateKeyPairSync('ed25519');
const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
const cryptoRoot = generateKeyPairSync('rsa', { modulusLength: 2048 });
const cryptoDevice = generateKeyPairSync('rsa', { modulusLength: 2048 });
const ca = certificate({ subject: 'Test-only root', issuer: 'Test-only root', key: cryptoRoot, signer: cryptoRoot.privateKey, ca: true });
const leaf = certificate({ subject: IKE, issuer: 'Test-only root', key: cryptoDevice, signer: cryptoRoot.privateKey, ca: false });
const leafX509 = new X509Certificate(leaf);
const THUMBPRINT = createHash('sha256').update(leafX509.raw).digest('hex');
const CSR = csr(cryptoDevice, 'linux.fixture.test').toString('base64url');

async function fixture(operation, options = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'st-portable-flow-'));
  try {
    const config = {
      schemaVersion: 1, platform: 'linux', acceptanceMode: true, deviceId: DEVICE,
      deviceDnsName: 'linux.fixture.test', stateDirectory: directory,
      brokerOrigin: 'https://broker.fixture.test', enrollmentOrigin: 'https://enroll.fixture.test',
      deviceCaPath: join(directory, 'device-ca.pem'), caPath: join(directory, 'site-ca.pem'),
      controlEndpoints: [{ address: '192.0.2.20', port: 443 }], dns: { servers: ['10.80.0.53'], domains: ['fixture.test'] },
      tunnelInterface: 'stxfrm0', installationBindingSha256: 'b'.repeat(64), native: { userUid: 1000, resolverUid: 193 },
      gateways: [{ id: 'gateway-01', address: '192.0.2.10', port: 500, remoteIdentity: 'gateway.fixture.test', admissionOrigin: 'https://gateway.fixture.test:9444' }],
      assertionTrust: { mode: 'migration', ed25519KeyId: 'fixture-ed25519', publicKeyPem },
      leaseSeconds: 10, monitorIntervalMs: 1000, requestTimeoutMs: 1000,
    };
    await writeFile(config.deviceCaPath, ca, { mode: 0o600 });
    const calls = []; const requests = []; const events = [];
    const context = { now: Date.now(), options, config, calls, requests, events, directory };
    const observed = { connected: true, enforced: true, protectedDns: true };
    const platform = {
      async inspect() { return { os: { family: 'linux', version: 'fixture', build: 'fixture', architecture: 'x64' } }; },
      async protect(plan) { calls.push(['protect', structuredClone(plan)]); return { enforced: true, protectedDns: false }; },
      async connect(plan) { calls.push(['connect', structuredClone(plan)]); if (options.nativeFailure) throw options.nativeFailure; return observed; },
      async refresh(plan) { calls.push(['refresh', structuredClone(plan)]); return observed; },
      async status(plan) { calls.push(['status', structuredClone(plan)]); return await options.status?.(context) ?? observed; },
      async disconnect(plan) { calls.push(['disconnect', structuredClone(plan)]); await options.disconnect?.(context); return { enforced: true, connected: false }; },
      async createEnrollment(request) { calls.push(['createEnrollment', request]); return { csrDer: CSR, keyReference: join(directory, 'pending-key.pem') }; },
      async installCertificate(issued, keyReference) {
        calls.push(['installCertificate', issued, keyReference]);
        const override = await options.installCertificate?.(issued, keyReference, context);
        if (override !== undefined) return override;
        return { certificatePath: join(directory, 'device.pem'), privateKeyPath: keyReference, caPath: config.deviceCaPath, ikeIdentity: IKE };
      },
    };
    const transport = {
      async request(request) {
        requests.push(structuredClone(request));
        if (options.intercept) {
          const intercepted = await options.intercept(request, context);
          if (intercepted !== undefined) return intercepted;
        }
        const path = new URL(request.url).pathname;
        if (path === '/api/v1/client/applications') return response(catalog(context));
        if (path === '/api/v1/tunnel/assertions') { context.assertionRequest = request; return response(assertionResponse(request.body, context)); }
        if (path === '/admissions') { context.admissionRequest = request; return response('', 204); }
        if (path === '/admission-evidence') {
          const body = {
            kind: 'secure-transmission.ike-admission-evidence.v1', device_id: DEVICE,
            tunnel_instance_id: context.assertionRequest.body.tunnel_instance_id,
            certificate_thumbprint_sha256: THUMBPRINT, authenticated_ike_identity: IKE,
          };
          options.changeProof?.(body); return response(body);
        }
        if (path === '/api/v1/device-certificates/enroll' || path === '/api/v1/device-certificates/renew') {
          const issued = {
            leaf_certificate_der: leafX509.raw.toString('base64url'),
            issuer_certificates_der: [new X509Certificate(ca).raw.toString('base64url')], ike_identity: IKE,
          };
          options.changeIssued?.(issued); return response(issued);
        }
        if (path === '/api/v1/device-certificates/revoke') return response('', options.revokeStatus ?? 204);
        if (path === '/api/v1/auth/logout') return response({ success: true });
        throw new Error(`Unexpected fixture request: ${path}`);
      },
    };
    const client = new PortableClient(config, platform, {
      transport, clock: () => context.now, sleep: async (duration) => { context.now += duration; options.onSleep?.(context); },
      event: (event) => events.push(event),
    });
    await client.initialize();
    client.credential = { deviceId: DEVICE, certificateThumbprintSha256: THUMBPRINT, ikeIdentity: IKE,
      certificatePath: join(directory, 'device.pem'), privateKeyPath: join(directory, 'device-key.pem'), caPath: config.deviceCaPath,
      notAfter: new Date(context.now + 3600000).toISOString(), attested: false };
    client.session = { cookie: `st_session_${'c'.repeat(43)}`, csrf: 's'.repeat(43), subject: USER, expiresAt: new Date(context.now + 300000).toISOString() };
    Object.assign(context, { client, platform, transport });
    await operation(context);
  } finally { await rm(directory, { recursive: true, force: true }); }
}

test('broker assertion and one-use gateway evidence precede release of native application access', async () => {
  await fixture(async ({ client, config, calls, requests, events, directory }) => {
    const established = await client.establish(APP, config.gateways[0]);
    assert.equal(established.applicationId, APP);
    assert.deepEqual(calls.map(([method]) => method), ['protect', 'connect', 'refresh']);
    assert.equal(calls[1][1].deferApplicationAccess, true);
    assert.equal(calls[2][1].deferApplicationAccess, false);
    const admission = requests.find((request) => new URL(request.url).pathname === '/admissions');
    assert.equal(admission.clientCertificate, true);
    assert.equal(admission.body.device_id, DEVICE);
    assert.equal(admission.body.remote_identity, `${established.tunnelInstanceId}.${requests[1].body.client_nonce}`);
    assert.ok(requests[1].headers.cookie.startsWith('st_session='));
    assert.equal(requests[1].headers['x-csrf-token'], client.session.csrf);
    assert.equal(JSON.parse(await readFile(join(directory, 'policy-high-water.json'), 'utf8'))['gateway-01'], 5);
    assert.equal(JSON.parse(await readFile(join(directory, 'session.json'), 'utf8')).phase, 'connected');
    assert.equal(events.length, 1);
    assert.doesNotMatch(JSON.stringify(events), /st_session_|stb1\.|"assertion"|"privateKey"/u);
  });
});

for (const [title, mutation, expected] of [
  ['another application', (claims) => { claims.application_id = OTHER_APP; }, 'ASSERTION_BINDING_REJECTED'],
  ['another gateway', (claims) => { claims.aud = 'gateway-02'; }, 'ASSERTION_BINDING_REJECTED'],
  ['a different nonce', (claims) => { claims.client_nonce_sha256 = 'a'.repeat(43); }, 'ASSERTION_BINDING_REJECTED'],
  ['an expired assertion', (claims, context) => { claims.exp = Math.floor(context.now / 1000) - 1; }, 'ASSERTION_TIME_REJECTED'],
  ['a network outside selected application', (claims) => { claims.protected_networks = ['10.81.0.0/24']; }, 'APPLICATION_SCOPE_REJECTED'],
]) {
  test(`signed assertion for ${title} cannot reach native tunnel admission`, async () => {
    await fixture(async ({ client, config, calls, requests }) => {
      await assert.rejects(client.establish(APP, config.gateways[0]), (error) => error.code === expected);
      assert.equal(calls.some(([method]) => method === 'connect'), false);
      assert.equal(requests.some((request) => new URL(request.url).pathname === '/admissions'), false);
    }, { changeClaims: mutation });
  });
}

test('persisted gateway high-water rejects an otherwise valid older policy', async () => {
  await fixture(async ({ client, config, calls }) => {
    await writePrivateJson(client.path('policy-high-water.json'), { 'gateway-01': 6 });
    await assert.rejects(client.establish(APP, config.gateways[0]), (error) => error.code === 'ASSERTION_ROLLBACK_REJECTED');
    assert.equal(calls.length, 0);
  });
});

test('unavailable application catalogue stops before an assertion is issued', async () => {
  await fixture(async ({ client, config, requests }) => {
    await assert.rejects(client.establish(APP, config.gateways[0]), (error) => error.code === 'APPLICATION_NOT_AUTHORIZED');
    assert.equal(requests.length, 1);
  }, { changeCatalog: (body) => { body.items[0].state = 'unavailable'; } });
});

test('wrong authenticated IKE proof cannot release deferred native application permits', async () => {
  await fixture(async ({ client, config, calls, directory }) => {
    await assert.rejects(client.establish(APP, config.gateways[0]), (error) => error.code === 'IKE_ADMISSION_BINDING_REJECTED');
    assert.equal(calls.some(([method]) => method === 'refresh'), false);
    assert.equal(JSON.parse(await readFile(join(directory, 'session.json'), 'utf8')).phase, 'connecting');
  }, { changeProof: (body) => { body.certificate_thumbprint_sha256 = '0'.repeat(64); } });
});

test('one-use gateway evidence wait is bounded and leaves application access deferred', async () => {
  await fixture(async ({ client, config, calls, now }) => {
    await assert.rejects(client.establish(APP, config.gateways[0]), (error) => error.code === 'IKE_ADMISSION_UNPROVEN');
    assert.equal(calls.some(([method]) => method === 'refresh'), false);
    assert.ok(client.clock() - now >= 10000);
    assert.ok(client.clock() - now <= 10250);
  }, { intercept: (request) => new URL(request.url).pathname === '/admission-evidence' ? response({ error: 'not_ready' }, 404) : undefined });
});

test('foreground connect abort closes native access, clears the user session and persists only protected state', async () => {
  const controller = new AbortController();
  await fixture(async ({ client, calls, directory, requests }) => {
    client.posture = async () => {}; client.login = async () => {};
    await client.connect(APP, { signal: controller.signal });
    assert.equal(client.activePlan, null);
    assert.equal(client.session, null);
    assert.ok(calls.some(([method]) => method === 'status'));
    assert.equal(calls.at(-1)[0], 'disconnect');
    const saved = await readFile(join(directory, 'session.json'), 'utf8');
    assert.equal(JSON.parse(saved).phase, 'protected');
    assert.doesNotMatch(saved, /st_session_|csrf|"assertion"/u);
    assert.ok(requests.some((request) => new URL(request.url).pathname === '/api/v1/auth/logout'));
  }, { intercept: discovery, onSleep: () => controller.abort() });
});

test('foreground connection rejects wrong proof and cleans up the native tunnel before returning', async () => {
  await fixture(async ({ client, calls, directory }) => {
    client.posture = async () => {}; client.login = async () => {};
    await assert.rejects(client.connect(APP), (error) => error.code === 'IKE_ADMISSION_BINDING_REJECTED');
    assert.equal(client.activePlan, null); assert.equal(client.session, null);
    assert.ok(calls.some(([method]) => method === 'disconnect'));
    assert.equal(calls.some(([method]) => method === 'refresh'), false);
    assert.equal(JSON.parse(await readFile(join(directory, 'session.json'), 'utf8')).phase, 'protected');
  }, { intercept: discovery, changeProof: (body) => { body.device_id = OTHER_APP; } });
});

test('foreground cleanup still attempts broker logout when native disconnection fails', async () => {
  const controller = new AbortController();
  await fixture(async ({ client, requests }) => {
    client.posture = async () => {}; client.login = async () => {};
    await assert.rejects(client.connect(APP, { signal: controller.signal }), (error) => error.code === 'NATIVE_CLEANUP_FAILED');
    assert.equal(client.session, null);
    assert.ok(requests.some((request) => new URL(request.url).pathname === '/api/v1/auth/logout'));
  }, { intercept: discovery, onSleep: () => controller.abort(),
    disconnect: async () => { throw Object.assign(new Error('fixture failed native cleanup'), { code: 'NATIVE_CLEANUP_FAILED' }); } });
});

test('native failure cannot reach gateway proof or activate application permits', async () => {
  const failure = Object.assign(new Error('fixture native failure'), { code: 'NATIVE_STATE_LOST' });
  await fixture(async ({ client, config, calls, requests }) => {
    await assert.rejects(client.establish(APP, config.gateways[0]), (error) => error === failure);
    assert.equal(calls.some(([method]) => method === 'refresh'), false);
    assert.equal(requests.some((request) => new URL(request.url).pathname === '/admission-evidence'), false);
  }, { nativeFailure: failure });
});

test('enrollment persists the real issued identity only after chain and native installation succeed', async () => {
  await fixture(async ({ client, calls, requests, directory }) => {
    client.credential = null; client.session = null;
    const pending = await client.prepareEnrollment();
    assert.equal(pending.csrDer, CSR);
    assert.equal(pending.attested, false);
    const bootstrap = join(directory, 'bootstrap.txt');
    await writeFile(bootstrap, 'stb1.fixture-authorization\n', { mode: 0o600 });
    const result = await client.enroll({ bootstrapFile: bootstrap });
    assert.equal(result.certificateThumbprintSha256, THUMBPRINT);
    assert.equal(client.credential.ikeIdentity, IKE);
    assert.equal(calls.filter(([method]) => method === 'createEnrollment').length, 1);
    assert.equal(calls.filter(([method]) => method === 'installCertificate').length, 1);
    assert.equal(requests[0].body.csr_der, CSR);
    assert.equal(requests[0].clientCertificate, false);
    assert.equal(requests[0].headers.authorization, 'Bearer stb1.fixture-authorization');
    const saved = JSON.parse(await readFile(join(directory, 'credential.json'), 'utf8'));
    assert.equal(saved.attested, false);
    await assert.rejects(readFile(join(directory, 'pending-enrollment.json')), { code: 'ENOENT' });
  });
});

test('preparing a second enrollment cannot overwrite the pending CSR and orphan its key', async () => {
  await fixture(async ({ client, calls, directory }) => {
    client.credential = null;
    await client.prepareEnrollment();
    const before = await readFile(join(directory, 'pending-enrollment.json'), 'utf8');
    await assert.rejects(client.prepareEnrollment(), (error) => error.code === 'ENROLLMENT_PENDING');
    assert.equal(calls.filter(([method]) => method === 'createEnrollment').length, 1);
    assert.equal(await readFile(join(directory, 'pending-enrollment.json'), 'utf8'), before);
  });
});

test('issued chain ending at another trusted-root file is rejected before native installation', async () => {
  await fixture(async ({ client, config, calls, directory }) => {
    client.credential = null; client.session = null;
    const wrongRootKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const wrongRoot = certificate({ subject: 'Other test root', issuer: 'Other test root', key: wrongRootKey, signer: wrongRootKey.privateKey, ca: true });
    await writeFile(config.deviceCaPath, wrongRoot, { mode: 0o600 });
    await client.prepareEnrollment();
    const bootstrap = join(directory, 'bootstrap.txt'); await writeFile(bootstrap, 'stb1.fixture-authorization', { mode: 0o600 });
    await assert.rejects(client.enroll({ bootstrapFile: bootstrap }), (error) => error.code === 'CERTIFICATE_ANCHOR_REJECTED');
    assert.equal(calls.some(([method]) => method === 'installCertificate'), false);
    assert.equal(client.credential, null);
    await assert.rejects(readFile(join(directory, 'credential.json')), { code: 'ENOENT' });
    assert.ok(JSON.parse(await readFile(join(directory, 'pending-enrollment.json'), 'utf8')).keyReference);
  });
});

test('a forged issuer chain is rejected even when its root is separately well formed', async () => {
  const otherKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const forgedIssuer = certificate({ subject: 'Other root', issuer: 'Other root', key: otherKey, signer: otherKey.privateKey, ca: true });
  await fixture(async ({ client, calls, directory }) => {
    client.credential = null;
    await client.prepareEnrollment();
    const bootstrap = join(directory, 'bootstrap.txt'); await writeFile(bootstrap, 'stb1.fixture-authorization', { mode: 0o600 });
    await assert.rejects(client.enroll({ bootstrapFile: bootstrap }), (error) => error.code === 'CERTIFICATE_CHAIN_INVALID');
    assert.equal(calls.some(([method]) => method === 'installCertificate'), false);
    assert.equal(client.credential, null);
  }, { changeIssued: (issued) => { issued.issuer_certificates_der = [new X509Certificate(forgedIssuer).raw.toString('base64url')]; } });
});

test('cached issued bytes resume local installation without replaying the consumed bootstrap', async () => {
  let installs = 0;
  await fixture(async ({ client, requests, directory }) => {
    client.credential = null; client.session = null;
    const bootstrap = join(directory, 'bootstrap.txt'); await writeFile(bootstrap, 'stb1.fixture-authorization', { mode: 0o600 });
    await assert.rejects(client.enroll({ bootstrapFile: bootstrap }), (error) => error.code === 'INSTALL_INTERRUPTED');
    assert.equal(requests.length, 1);
    const cached = await readFile(join(directory, 'pending-issued.json'), 'utf8');
    assert.doesNotMatch(cached, /stb1\.|authorization|BEGIN.*PRIVATE/u);
    await unlink(bootstrap);
    await unlink(join(directory, 'pending-enrollment.json'));
    const completed = await client.enroll({ bootstrapFile: bootstrap });
    assert.equal(completed.certificateThumbprintSha256, THUMBPRINT);
    assert.equal(requests.length, 1);
    assert.equal(installs, 2);
    await assert.rejects(readFile(join(directory, 'pending-issued.json')), { code: 'ENOENT' });
  }, { installCertificate: async () => {
    if (++installs === 1) throw Object.assign(new Error('fixture local interruption'), { code: 'INSTALL_INTERRUPTED' });
  } });
});

test('cached issuance cannot be resumed for a different device or operation', async () => {
  await fixture(async ({ client, requests, calls, directory }) => {
    client.credential = null;
    const bootstrap = join(directory, 'bootstrap.txt'); await writeFile(bootstrap, 'stb1.fixture-authorization', { mode: 0o600 });
    await assert.rejects(client.enroll({ bootstrapFile: bootstrap }), (error) => error.code === 'INSTALL_INTERRUPTED');
    const cached = JSON.parse(await readFile(join(directory, 'pending-issued.json'), 'utf8'));
    cached.deviceId = OTHER_APP;
    await writePrivateJson(join(directory, 'pending-issued.json'), cached);
    await assert.rejects(client.enroll({ bootstrapFile: bootstrap }), (error) => error.code === 'ENROLLMENT_CACHE_INVALID');
    assert.equal(requests.length, 1);
    assert.equal(calls.filter(([method]) => method === 'installCertificate').length, 1);
  }, { installCertificate: async () => { throw Object.assign(new Error('fixture local interruption'), { code: 'INSTALL_INTERRUPTED' }); } });
});

test('cached issuance completes cleanup after a credential-write interruption without another CA request', async () => {
  let installs = 0;
  await fixture(async ({ client, config, platform, transport, requests, directory }) => {
    client.credential = null;
    const bootstrap = join(directory, 'bootstrap.txt'); await writeFile(bootstrap, 'stb1.fixture-authorization', { mode: 0o600 });
    await assert.rejects(client.enroll({ bootstrapFile: bootstrap }), (error) => error.code === 'INSTALL_INTERRUPTED');
    const cached = JSON.parse(await readFile(join(directory, 'pending-issued.json'), 'utf8'));
    await writePrivateJson(join(directory, 'credential.json'), {
      deviceId: DEVICE, certificateThumbprintSha256: THUMBPRINT, ikeIdentity: IKE, status: 'active', attested: false,
      certificatePath: join(directory, 'device.pem'), privateKeyPath: cached.pending.keyReference, caPath: config.deviceCaPath,
      notAfter: new Date(leafX509.validTo).toISOString(),
    });
    await unlink(join(directory, 'pending-enrollment.json'));
    await unlink(bootstrap);
    const restarted = new PortableClient(config, platform, { transport });
    await restarted.initialize();
    const resumed = await restarted.enroll({ bootstrapFile: bootstrap });
    assert.equal(resumed.certificateThumbprintSha256, THUMBPRINT);
    assert.equal(requests.length, 1);
    await assert.rejects(readFile(join(directory, 'pending-issued.json')), { code: 'ENOENT' });
  }, { installCertificate: async () => {
    if (++installs === 1) throw Object.assign(new Error('fixture local interruption'), { code: 'INSTALL_INTERRUPTED' });
  } });
});

test('renewal uses current certificate mTLS and sends no new bootstrap bearer', async () => {
  await fixture(async ({ client, requests }) => {
    await client.prepareEnrollment();
    const result = await client.enroll({ renewal: true });
    assert.equal(result.certificateThumbprintSha256, THUMBPRINT);
    assert.equal(requests[0].clientCertificate, true);
    assert.equal(requests[0].body.current_certificate_thumbprint_sha256, THUMBPRINT);
    assert.equal(requests[0].headers.authorization, undefined);
  });
});

test('revocation closes native access before contacting the certificate lifecycle API', async () => {
  await fixture(async ({ client, calls, requests }) => {
    const result = await client.revoke('test_revocation');
    assert.equal(result.revoked, true);
    assert.equal(calls[0][0], 'disconnect');
    assert.equal(requests[0].clientCertificate, true);
    assert.equal(requests[0].body.certificate_thumbprint_sha256, THUMBPRINT);
    assert.equal(requests[0].body.reason, 'test_revocation');
    assert.equal(requests[0].headers.authorization, undefined);
  });
});

test('successful revocation is durable and prevents local catalogue use after restart', async () => {
  await fixture(async ({ client, config, platform, transport, directory }) => {
    await client.revoke('test_revocation');
    assert.equal(JSON.parse(await readFile(join(directory, 'credential.json'), 'utf8')).status, 'revoked');
    assert.equal((await client.status()).enrolled, false);
    const restarted = new PortableClient(config, platform, { transport });
    await restarted.initialize();
    await assert.rejects(restarted.catalog(), (error) => error.code === 'DEVICE_NOT_ENROLLED');
  });
});

test('revocation rejects an HTTP200 success-looking body rather than requiring only truthy JSON', async () => {
  await fixture(async ({ client, calls }) => {
    await assert.rejects(client.revoke('test_revocation'), (error) => error.code === 'HTTP_200');
    assert.equal(calls[0][0], 'disconnect');
  }, { revokeStatus: 200 });
});

test('watchdog closes an expired native lease even when its owning PID still exists', async () => {
  await fixture(async ({ client, config, calls, now }) => {
    const controller = new AbortController();
    const plan = client.plan(config.gateways[0], [{ id: APP, address: '10.80.0.2', protocol: 'tcp', port: 443 }]);
    plan.expiresAt = new Date(now - 1).toISOString();
    await writePrivateJson(client.path('session.json'), { phase: 'connected', ownerPid: process.pid, plan });
    client.sleep = async () => controller.abort();
    await client.watch({ signal: controller.signal });
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], 'disconnect');
  });
});

for (const [label, nativeResult] of [
  ['lost connection', { connected: false, enforced: true, protectedDns: true }],
  ['filter drift', { connected: true, enforced: false, protectedDns: true }],
  ['DNS drift', { connected: true, enforced: true, protectedDns: false }],
  ['unreadable native state', null],
]) {
  test(`watchdog independently closes ${label} while the owner is alive and its lease is current`, async () => {
    await fixture(async ({ client, config, calls }) => {
      const controller = new AbortController();
      const plan = client.plan(config.gateways[0], [{ id: APP, address: '10.80.0.2', protocol: 'tcp', port: 443 }]);
      await writePrivateJson(client.path('session.json'), { phase: 'connected', ownerPid: process.pid, plan });
      client.sleep = async () => controller.abort();
      await client.watch({ signal: controller.signal });
      assert.deepEqual(calls.map(([method]) => method), ['status', 'disconnect']);
    }, { status: async () => {
      if (nativeResult === null) throw Object.assign(new Error('fixture native state unavailable'), { code: 'NATIVE_READBACK_FAILED' });
      return nativeResult;
    } });
  });
}

test('watchdog readback preserves a healthy current connection without renewing its lease', async () => {
  await fixture(async ({ client, config, calls }) => {
    const controller = new AbortController();
    const plan = client.plan(config.gateways[0], [{ id: APP, address: '10.80.0.2', protocol: 'tcp', port: 443 }]);
    await writePrivateJson(client.path('session.json'), { phase: 'connected', ownerPid: process.pid, plan });
    client.sleep = async () => controller.abort();
    await client.watch({ signal: controller.signal });
    assert.deepEqual(calls.map(([method]) => method), ['status']);
    const retained = JSON.parse(await readFile(client.path('session.json'), 'utf8'));
    assert.equal(retained.plan.expiresAt, plan.expiresAt);
  });
});

test('watchdog rereads an expired snapshot after a concurrent native lease transition', { timeout: 5000 }, async () => {
  await fixture(async ({ client, config, platform, transport, calls, now }) => {
    const controller = new AbortController();
    const observer = new PortableClient(config, platform, { transport, clock: () => now,
      sleep: async () => controller.abort() });
    await observer.initialize();
    const expired = client.plan(config.gateways[0], [{ id: APP, address: '10.80.0.2', protocol: 'tcp', port: 443 }]);
    expired.expiresAt = new Date(now - 1).toISOString();
    const refreshed = { ...expired, expiresAt: new Date(now + 10000).toISOString() };
    let notifyContended;
    const contended = new Promise((resolve) => { notifyContended = resolve; });
    observer.nativeTransition.sleep = async (duration) => { notifyContended(); await new Promise((resolve) => setTimeout(resolve, duration)); };
    let watching;
    await client.nativeOperation(async () => {
      await writePrivateJson(client.path('session.json'), { phase: 'connected', ownerPid: process.pid, plan: expired });
      watching = observer.watch({ signal: controller.signal });
      await contended;
      await writePrivateJson(client.path('session.json'), { phase: 'connected', ownerPid: process.pid, plan: refreshed });
    });
    await watching;
    assert.deepEqual(calls.map(([method]) => method), ['status']);
    assert.equal(calls[0][1].expiresAt, refreshed.expiresAt);
  });
});

test('watchdog does not disconnect a changed owner snapshot after failed native readback', async () => {
  await fixture(async ({ client, config, calls }) => {
    const controller = new AbortController();
    const plan = client.plan(config.gateways[0], [{ id: APP, address: '10.80.0.2', protocol: 'tcp', port: 443 }]);
    await writePrivateJson(client.path('session.json'), { phase: 'connected', ownerPid: process.pid, plan });
    client.sleep = async () => controller.abort();
    await client.watch({ signal: controller.signal });
    assert.deepEqual(calls.map(([method]) => method), ['status']);
  }, { status: async ({ client, now }) => {
    await writePrivateJson(client.path('session.json'), { phase: 'connecting', ownerPid: process.pid,
      plan: { ...client.plan(), expiresAt: new Date(now + 20000).toISOString() } });
    return { connected: false, enforced: true, protectedDns: false };
  } });
});

test('native activation and durable session publication share the same transition lock', async () => {
  await fixture(async ({ client, config }) => {
    const original = client.saveSession.bind(client);
    const phases = [];
    client.saveSession = async (phase) => {
      const owner = await client.nativeTransition.readOwner();
      assert.equal(owner?.ownerPid, process.pid);
      phases.push(phase); await original(phase);
    };
    await client.establish(APP, config.gateways[0]);
    assert.deepEqual(phases, ['connecting', 'connecting', 'connected']);
  });
});

test('watchdog emergency closes a stalled transition after its latest lease expires', async () => {
  await fixture(async ({ client, config, calls, now }) => {
    const plan = client.plan(config.gateways[0], [{ id: APP, address: '10.80.0.2', protocol: 'tcp', port: 443 }]);
    plan.expiresAt = new Date(now - 1).toISOString();
    await writePrivateJson(client.path('session.json'), { phase: 'connected', ownerPid: process.pid, plan });
    client.nativeTransition.run = async () => { throw Object.assign(new Error('held by stalled owner'), { code: 'NATIVE_TRANSITION_BUSY' }); };
    await assert.rejects(client.watch(), { code: 'NATIVE_TRANSITION_BUSY' });
    assert.deepEqual(calls.map(([method]) => method), ['disconnect']);
    assert.equal(JSON.parse(await readFile(client.path('stop-request'), 'utf8')).reason, 'watchdog_native_failure');
  });
});

for (const nativeReady of [false, true]) {
  test(`watchdog ${nativeReady ? 'inspects' : 'defers'} an admission-pending session with nativeReady=${nativeReady}`, async () => {
    await fixture(async ({ client, config, calls }) => {
      const controller = new AbortController();
      const plan = client.plan(config.gateways[0], [{ id: APP, address: '10.80.0.2', protocol: 'tcp', port: 443 }]);
      await writePrivateJson(client.path('session.json'), { phase: 'connecting', nativeReady, ownerPid: process.pid, plan });
      client.sleep = async () => controller.abort();
      await client.watch({ signal: controller.signal });
      assert.deepEqual(calls.map(([method]) => method), nativeReady ? ['status', 'disconnect'] : []);
    }, { status: async () => ({ connected: false, enforced: true, protectedDns: false }) });
  });
}

test('recover refuses a live owner even when its operation lease is stale', async () => {
  await fixture(async ({ client, calls, directory, now }) => {
    await mkdir(join(directory, 'session.lock'), { mode: 0o700 });
    await writePrivateJson(join(directory, 'operation.json'), { ownerPid: process.pid, expiresAt: new Date(now - 1000).toISOString() });
    await assert.rejects(client.recover(), (error) => error.code === 'CLIENT_OWNER_ALIVE');
    assert.equal((await lstat(join(directory, 'session.lock'))).isDirectory(), true);
    assert.equal(calls.length, 0);
  });
});

test('recover closes native grants before removing only its verified dead owner lock', async () => {
  const child = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
  assert.equal(child.status, 0);
  const deadPid = Number(child.stdout);
  assert.throws(() => process.kill(deadPid, 0), (error) => error.code === 'ESRCH');
  await fixture(async ({ client, directory, now }) => {
    await mkdir(join(directory, 'session.lock'), { mode: 0o700 });
    await writePrivateJson(join(directory, 'operation.json'), { ownerPid: deadPid, expiresAt: new Date(now + 60000).toISOString() });
    const recovered = await client.recover();
    assert.equal(recovered.recovered, true);
    assert.equal(recovered.ownerPid, deadPid);
    await assert.rejects(lstat(join(directory, 'session.lock')), { code: 'ENOENT' });
    await assert.rejects(readFile(join(directory, 'operation.json')), { code: 'ENOENT' });
    assert.equal(JSON.parse(await readFile(join(directory, 'session.json'), 'utf8')).phase, 'protected');
  }, { disconnect: async ({ directory }) => {
    assert.equal((await lstat(join(directory, 'session.lock'))).isDirectory(), true);
    assert.equal(JSON.parse(await readFile(join(directory, 'operation.json'), 'utf8')).ownerPid, deadPid);
  } });
});

test('recover cannot infer an owner from a bare lock directory', async () => {
  await fixture(async ({ client, directory }) => {
    await mkdir(join(directory, 'session.lock'), { mode: 0o700 });
    await assert.rejects(client.recover(), (error) => error.code === 'CLIENT_LOCK_UNVERIFIED');
    assert.equal((await lstat(join(directory, 'session.lock'))).isDirectory(), true);
  });
});

test('concurrent recovery cannot remove another recovery owner or overwrite its metadata', async () => {
  const child = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
  const deadPid = Number(child.stdout);
  let announce; let release;
  const entered = new Promise((resolve) => { announce = resolve; });
  const paused = new Promise((resolve) => { release = resolve; });
  await fixture(async ({ client, directory, now }) => {
    await mkdir(join(directory, 'session.lock'), { mode: 0o700 });
    const operation = { ownerPid: deadPid, operationId: 'old-fixture-operation', expiresAt: new Date(now + 60000).toISOString() };
    await writePrivateJson(join(directory, 'operation.json'), operation);
    const first = client.recover();
    await entered;
    try {
      await assert.rejects(client.recover(), (error) => error.code === 'CLIENT_BUSY');
      await assert.rejects(client.exclusive(async () => {}), (error) => error.code === 'CLIENT_BUSY');
      assert.deepEqual(JSON.parse(await readFile(join(directory, 'operation.json'), 'utf8')), operation);
    } finally { release(); }
    assert.equal((await first).recovered, true);
  }, { disconnect: async () => { announce(); await paused; } });
});

test('an exclusive operation cannot start in the session-lock gap while recovery remains active', async () => {
  const child = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
  const deadPid = Number(child.stdout);
  await fixture(async ({ client, directory, now }) => {
    await mkdir(join(directory, 'session.lock'), { mode: 0o700 });
    await writePrivateJson(join(directory, 'operation.json'), { ownerPid: deadPid, operationId: 'old-fixture-operation', expiresAt: new Date(now + 60000).toISOString() });
    assert.equal((await client.recover()).recovered, true);
  }, { disconnect: async ({ client, directory }) => {
    // Expose the post-release session-lock boundary while the real recovery
    // marker remains held. The attempted new owner must preserve old metadata.
    await rmdir(join(directory, 'session.lock'));
    await assert.rejects(client.exclusive(async () => {}), (error) => error.code === 'CLIENT_BUSY');
    assert.equal(JSON.parse(await readFile(join(directory, 'operation.json'), 'utf8')).ownerPid, deadPid);
    await mkdir(join(directory, 'session.lock'), { mode: 0o700 });
  } });
});

test('changed operation ownership during recovery retains the newer lock and metadata', async () => {
  const child = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
  const deadPid = Number(child.stdout);
  await fixture(async ({ client, directory, now }) => {
    await mkdir(join(directory, 'session.lock'), { mode: 0o700 });
    await writePrivateJson(join(directory, 'operation.json'), { ownerPid: deadPid, operationId: 'old-fixture-operation', expiresAt: new Date(now + 60000).toISOString() });
    await assert.rejects(client.recover(), (error) => error.code === 'CLIENT_OWNER_CHANGED');
    assert.equal((await lstat(join(directory, 'session.lock'))).isDirectory(), true);
    assert.equal(JSON.parse(await readFile(join(directory, 'operation.json'), 'utf8')).ownerPid, process.pid);
  }, { disconnect: async ({ directory, now }) => {
    await writePrivateJson(join(directory, 'operation.json'), { ownerPid: process.pid, operationId: 'new-fixture-operation', expiresAt: new Date(now + 60000).toISOString() });
  } });
});

function response(body, status = 200) { return { status, headers: {}, body }; }
function discovery(request, context) {
  if (new URL(request.url).pathname !== '/api/v1/tunnel/endpoints') return undefined;
  const gateway = context.config.gateways[0];
  return response({ device_id: DEVICE, items: [{ gateway_id: gateway.id, host: gateway.address, port: gateway.port,
    protocol: 'ikev2', security_profiles: ['ikev2-classical-p384-aes256gcm-sha384-v1'],
    lease_expires_at: new Date(context.now + 60000).toISOString() }] });
}
function catalog(context) {
  const body = { schemaVersion: 1, deviceContext: 'certificate', generatedAt: new Date().toISOString(), items: [{
    applicationId: APP, fqdn: 'erp.fixture.test', protocol: 'tcp', port: 443, vip: '10.80.0.2',
    launchUri: 'https://erp.fixture.test/', state: 'available', policyGeneration: 5, firewallGeneration: 5,
  }] };
  context.options.changeCatalog?.(body); return body;
}
function assertionResponse(request, context) {
  const seconds = Math.floor(context.now / 1000);
  const claims = {
    iss: 'secure-transmission-session-broker', jti: ASSERTION, sub: USER, aud: request.gateway_id,
    device_id: DEVICE, application_id: request.application_id, tunnel_instance_id: request.tunnel_instance_id,
    certificate_thumbprint_sha256: THUMBPRINT,
    client_nonce_sha256: createHash('sha256').update(Buffer.from(request.client_nonce, 'base64url')).digest('base64url'),
    policy_generation: 5, iat: seconds, nbf: seconds, exp: seconds + 45,
    protected_networks: ['10.80.0.0/24'], protected_dns_servers: ['10.80.0.53'],
  };
  context.options.changeClaims?.(claims, context);
  const header = Buffer.from(JSON.stringify({ alg: 'EdDSA', kid: 'fixture-ed25519', typ: 'st+tunnel-assertion' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const unsigned = `${header}.${payload}`;
  const assertion = `${unsigned}.${sign(null, Buffer.from(unsigned), signer).toString('base64url')}`;
  return { assertion, assertion_id: claims.jti, device_id: DEVICE, application_id: request.application_id,
    gateway_id: request.gateway_id, policy_generation: claims.policy_generation, expires_at: new Date(claims.exp * 1000).toISOString(),
    protected_networks: claims.protected_networks, protected_dns_servers: claims.protected_dns_servers };
}

// Minimal test-only DER construction creates actual signed certificates/CSRs
// using Node crypto. It has no runtime role or external package dependency.
function der(tag, ...parts) {
  const bytes = Buffer.concat(parts.map((part) => Buffer.isBuffer(part) ? part : Buffer.from(part)));
  const length = bytes.length < 128 ? Buffer.from([bytes.length])
    : (() => { const encoded = []; let remaining = bytes.length; while (remaining) { encoded.unshift(remaining & 255); remaining >>>= 8; } return Buffer.from([0x80 | encoded.length, ...encoded]); })();
  return Buffer.concat([Buffer.from([tag]), length, bytes]);
}
function sequence(...parts) { return der(0x30, ...parts); }
function oid(hex) { return der(0x06, Buffer.from(hex, 'hex')); }
function algorithm() { return sequence(oid('2a864886f70d01010b'), der(0x05)); }
function name(commonName) { return sequence(der(0x31, sequence(oid('550403'), der(0x0c, Buffer.from(commonName))))); }
function extension(identifier, value, critical = false) { return sequence(oid(identifier), ...(critical ? [der(0x01, Buffer.from([255]))] : []), der(0x04, value)); }
function certificate({ subject, issuer, key, signer: signingKey, ca: isCa }) {
  const time = (milliseconds) => der(0x18, Buffer.from(new Date(milliseconds).toISOString().replaceAll(/[-:T]/gu, '').replace('.000', '')));
  const now = Math.floor(Date.now() / 1000) * 1000;
  const extensions = [extension('551d13', isCa ? sequence(der(0x01, Buffer.from([255]))) : sequence(), true)];
  if (!isCa) extensions.push(
    extension('551d25', sequence(oid('2b06010505070302'))),
    extension('551d11', sequence(der(0x82, Buffer.from(IKE)),
      der(0x86, Buffer.from(`urn:secure-transmission:device:${DEVICE}`)),
      der(0x86, Buffer.from(`urn:secure-transmission:device:${DEVICE}:certificate:${'0'.repeat(31)}1`)))),
  );
  const tbs = sequence(der(0xa0, der(0x02, Buffer.from([2]))), der(0x02, Buffer.from([1])), algorithm(), name(issuer),
    sequence(time(now - 60000), time(now + 3600000)), name(subject), key.publicKey.export({ type: 'spki', format: 'der' }),
    der(0xa3, sequence(...extensions)));
  const result = sequence(tbs, algorithm(), der(0x03, Buffer.from([0]), sign('sha256', tbs, signingKey)));
  return `-----BEGIN CERTIFICATE-----\n${result.toString('base64').match(/.{1,64}/gu).join('\n')}\n-----END CERTIFICATE-----\n`;
}
function csr(key, commonName) {
  const body = sequence(der(0x02, Buffer.from([0])), name(commonName), key.publicKey.export({ type: 'spki', format: 'der' }), der(0xa0));
  return sequence(body, algorithm(), der(0x03, Buffer.from([0]), sign('sha256', body, key.privateKey)));
}
