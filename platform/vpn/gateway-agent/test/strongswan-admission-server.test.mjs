import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import test from 'node:test';
import { AdmissionCache } from '../src/admission-cache.mjs';
import { deviceCertificateIkeIdentities } from '../src/device-ike-identity.mjs';
import {
  StrongSwanAdmissionServer,
  validateNetworkAdmissionCredentials,
} from '../src/strongswan-admission-server.mjs';
import {
  fakeAssertion,
  IDS,
  NONCE,
} from './helpers.mjs';

const OTHER_DEVICE_ID = '66666666-6666-4666-8666-666666666666';
const FIRST_IKE = deviceCertificateIkeIdentities(IDS.device, '11'.repeat(16));
const SECOND_IKE = deviceCertificateIkeIdentities(OTHER_DEVICE_ID, '22'.repeat(16));
const SERVER_CERTIFICATE_PEM = [
  '-----BEGIN CERTIFICATE-----',
  'U0VSVkVS',
  '-----END CERTIFICATE-----',
  '',
].join('\n');
const CLIENT_CA_PEM = [
  '-----BEGIN CERTIFICATE-----',
  'Q0E=',
  '-----END CERTIFICATE-----',
  '',
].join('\n');

function realisticallySizedV2Assertion() {
  const envelope = { format: 'secure-transmission.signed-envelope.v2', schemaVersion: 2,
    context: 'tunnel_assertion', generation: 42, previousGeneration: 41, issuedAt: '2026-10-24T10:00:00.000Z',
    payloadDigestSha256: 'a'.repeat(64), payload: { deviceId: IDS.device, applicationId: IDS.application, padding: 'x'.repeat(2000) },
    signatures: [{ algorithm: 'Ed25519', keyId: 'ed', signature: Buffer.alloc(64, 1).toString('base64url') },
      { algorithm: 'ML-DSA-65', keyId: 'ml', signature: Buffer.alloc(3309, 2).toString('base64url') }] };
  return `stv2.${Buffer.from(JSON.stringify(envelope)).toString('base64url')}`;
}

function fakeDeviceCertificate(ike, hostname = 'client-pc-01') {
  return {
    serialNumber: ike.serialNumber,
    subject: ike.subjectDn,
    subjectAltName: [
      `DNS:${ike.ikeIdentity}`,
      `DNS:${hostname}`,
      `URI:${ike.deviceUri}`,
      `URI:${ike.credentialUri}`,
    ].join(', '),
    toLegacyObject: () => ({ subject: { CN: ike.ikeIdentity } }),
  };
}

class FakeServer extends EventEmitter {
  constructor(listener) {
    super();
    this.listener = listener;
    this.listenOptions = null;
  }

  listen(options) {
    this.listenOptions = options;
    queueMicrotask(() => this.emit('listening'));
  }

  close(callback) {
    queueMicrotask(() => callback());
  }
}

function responseCapture() {
  let complete;
  const completed = new Promise((resolve) => { complete = resolve; });
  return {
    completed,
    response: {
      statusCode: null,
      headers: null,
      body: null,
      writeHead(statusCode, headers) {
        this.statusCode = statusCode;
        this.headers = headers;
      },
      end(body = '') {
        this.body = body;
        complete(this);
      },
    },
  };
}

function request(body, {
  certificateRaw,
  forwardedThumbprint,
  path = '/admissions',
} = {}) {
  const value = Readable.from([Buffer.from(JSON.stringify(body), 'utf8')]);
  value.method = 'POST';
  value.url = path;
  value.headers = {
    'content-type': 'application/json',
    ...(forwardedThumbprint === undefined
      ? {}
      : { 'x-secure-transmission-client-cert-sha256': forwardedThumbprint }),
  };
  value.socket = {
    authorized: certificateRaw !== undefined,
    getPeerCertificate: () => certificateRaw === undefined
      ? {}
      : { raw: certificateRaw },
  };
  return value;
}

function fakeAdmissionTlsCertificates(serverOverrides = {}, caOverrides = {}) {
  const serverCertificate = {
    ca: false,
    subject: 'CN=vpn-gw-01',
    subjectAltName: [
      'DNS:vpn-gw-01.campus.internal',
      'URI:urn:secure-transmission:gateway:vpn-gw-01',
    ].join(', '),
    keyUsage: ['1.3.6.1.5.5.7.3.1'],
    validFrom: 'Aug 1 00:00:00 2026 GMT',
    validTo: 'Aug 1 00:00:00 2027 GMT',
    checkHost: (identity) => (
      identity === 'vpn-gw-01.campus.internal' ? identity : undefined
    ),
    checkIP: () => undefined,
    checkPrivateKey: () => true,
    ...serverOverrides,
  };
  const clientCaCertificate = {
    ca: true,
    validFrom: 'Aug 1 00:00:00 2026 GMT',
    validTo: 'Aug 1 00:00:00 2036 GMT',
    ...caOverrides,
  };
  return (pem) => (
    pem.includes('U0VSVkVS') ? serverCertificate : clientCaCertificate
  );
}

function validateFakeAdmissionTls({
  serverOverrides = {},
  caOverrides = {},
  clientCaPem = CLIENT_CA_PEM,
} = {}) {
  validateNetworkAdmissionCredentials({
    config: { serverIdentity: 'vpn-gw-01.campus.internal' },
    gatewayId: 'vpn-gw-01',
    certificatePem: SERVER_CERTIFICATE_PEM,
    privateKeyPem: 'test-private-key',
    clientCaPem,
    createX509CertificateImplementation:
      fakeAdmissionTlsCertificates(serverOverrides, caOverrides),
    createPrivateKeyImplementation: () => ({ type: 'private' }),
    nowImplementation: () => new Date('2026-08-09T00:00:00.000Z'),
  });
}

test('admission TLS credentials are gateway-bound, role-separated, and use one exact client CA', () => {
  assert.doesNotThrow(() => validateFakeAdmissionTls());

  for (const input of [
    { serverOverrides: { subject: 'CN=vpn-gw-02' } },
    { serverOverrides: { keyUsage: ['1.3.6.1.5.5.7.3.2'] } },
    { serverOverrides: { checkHost: () => undefined } },
    { serverOverrides: { checkPrivateKey: () => false } },
    {
      serverOverrides: {
        subjectAltName: 'DNS:vpn-gw-01.campus.internal',
      },
    },
    { caOverrides: { ca: false } },
    { clientCaPem: `${CLIENT_CA_PEM}${CLIENT_CA_PEM}` },
  ]) {
    assert.throws(
      () => validateFakeAdmissionTls(input),
      (error) => error.code === 'INVALID_ADMISSION_TLS_CREDENTIALS',
    );
  }
});

test('network admission uses only the TLS peer certificate and TLS 1.3', async () => {
  const servers = [];
  const tlsOptions = [];
  const createServer = (listener) => {
    const server = new FakeServer(listener);
    servers.push(server);
    return server;
  };
  const createSecureServer = (options, listener) => {
    tlsOptions.push(options);
    return createServer(listener);
  };
  const cache = new AdmissionCache();
  const server = new StrongSwanAdmissionServer({
    config: {
      admissionSocketPath: '/run/secure-transmission-gateway-agent/admissions.sock',
      networkAdmission: {
        listenAddress: '0.0.0.0',
        listenPort: 9445,
        serverIdentity: 'vpn-gw-01.campus.internal',
        serverCertificateFile: '/run/credentials/admission.pem',
        serverKeyFile: '/run/credentials/admission.key',
        clientCaFile: '/run/credentials/client-ca.pem',
      },
    },
    gatewayId: 'vpn-gw-01',
    admissionCache: cache,
    platform: 'linux',
    createHttpServerImplementation: createServer,
    createHttpsServerImplementation: createSecureServer,
    readProtectedFileImplementation: async (path) => `test:${path}`,
    mkdirImplementation: async () => {},
    chmodImplementation: async () => {},
    removeStaleSocketImplementation: async () => {},
    createX509CertificateImplementation: (raw) => (
      Buffer.isBuffer(raw) && raw[0] === 19
        ? fakeDeviceCertificate(SECOND_IKE)
        : fakeDeviceCertificate(FIRST_IKE)
    ),
    validateNetworkAdmissionCredentialsImplementation: () => {},
  });

  await server.listen();
  assert.equal(servers.length, 2);
  assert.deepEqual(servers[1].listenOptions, {
    host: '0.0.0.0',
    port: 9445,
    exclusive: true,
  });
  assert.equal(tlsOptions[0].requestCert, true);
  assert.equal(tlsOptions[0].rejectUnauthorized, true);
  assert.equal(tlsOptions[0].minVersion, 'TLSv1.3');
  assert.equal(tlsOptions[0].maxVersion, 'TLSv1.3');

  const certificateRaw = Buffer.alloc(512, 17);
  const certificateThumbprint = createHash('sha256')
    .update(certificateRaw)
    .digest('hex');
  const remoteIdentity = `${IDS.tunnel}.${NONCE}`;
  const capture = responseCapture();
  const largeAssertion = realisticallySizedV2Assertion();
  assert.ok(Buffer.byteLength(largeAssertion) > 8192, 'The full signature envelope crosses the old admission body bound.');
  servers[1].listener(request({
    assertion: largeAssertion,
    certificate_thumbprint_sha256: certificateThumbprint,
    device_id: IDS.device,
    remote_identity: remoteIdentity,
  }, { certificateRaw }), capture.response);
  const response = await capture.completed;

  assert.equal(response.statusCode, 204);
  assert.equal(cache.snapshotForTest().count, 1);
  assert.equal(cache.snapshotForTest().assertionDigests.length, 1);
  assert.deepEqual(cache.snapshotForTest().ikeIdentities, FIRST_IKE.allowedIkeIdentities);

  const mismatchCapture = responseCapture();
  servers[1].listener(request({
    assertion: fakeAssertion(),
    device_id: '55555555-5555-4555-8555-555555555555',
    remote_identity: `${IDS.tunnel}.${NONCE}`,
  }, { certificateRaw }), mismatchCapture.response);
  const mismatchResponse = await mismatchCapture.completed;
  assert.equal(mismatchResponse.statusCode, 400);
  assert.match(mismatchResponse.body, /ADMISSION_DEVICE_SAN_MISMATCH/u);
  assert.equal(cache.snapshotForTest().count, 1);

  const pending = cache.consume({ remoteIdentity: FIRST_IKE.ikeIdentity });
  const early = responseCapture();
  servers[1].listener(request({
    certificate_thumbprint_sha256: certificateThumbprint,
    device_id: IDS.device, remote_identity: remoteIdentity,
  }, { certificateRaw, path: '/admission-evidence' }), early.response);
  assert.equal((await early.completed).statusCode, 409);
  pending.evidence.complete(() => true);
  const evidenceCapture = responseCapture();
  servers[1].listener(request({
    certificate_thumbprint_sha256: certificateThumbprint,
    device_id: IDS.device,
    remote_identity: remoteIdentity,
  }, {
    certificateRaw,
    path: '/admission-evidence',
  }), evidenceCapture.response);
  const evidenceResponse = await evidenceCapture.completed;
  assert.equal(evidenceResponse.statusCode, 200);
  assert.deepEqual(JSON.parse(evidenceResponse.body), {
    kind: 'secure-transmission.ike-admission-evidence.v1',
    device_id: IDS.device,
    tunnel_instance_id: IDS.tunnel,
    certificate_thumbprint_sha256: certificateThumbprint,
    authenticated_ike_identity: FIRST_IKE.ikeIdentity,
  });

  const replayCapture = responseCapture();
  servers[1].listener(request({
    certificate_thumbprint_sha256: certificateThumbprint,
    device_id: IDS.device,
    remote_identity: remoteIdentity,
  }, {
    certificateRaw,
    path: '/admission-evidence',
  }), replayCapture.response);
  assert.equal((await replayCapture.completed).statusCode, 409);

  const unixCapture = responseCapture();
  const unixNonce = Buffer.alloc(32, 19).toString('base64url');
  servers[0].listener(request({
    assertion: fakeAssertion(),
    certificate_der_base64: certificateRaw.toString('base64'),
    certificate_thumbprint_sha256: certificateThumbprint,
    device_id: IDS.device,
    remote_identity: `${IDS.tunnel2}.${unixNonce}`,
  }, { forwardedThumbprint: certificateThumbprint }), unixCapture.response);
  const unixResponse = await unixCapture.completed;
  assert.equal(unixResponse.statusCode, 204);
  assert.equal(cache.snapshotForTest().count, 1);

  const secondCertificateRaw = Buffer.alloc(512, 19);
  const secondNonce = Buffer.alloc(32, 20).toString('base64url');
  const duplicateHostnameCapture = responseCapture();
  servers[1].listener(request({
    assertion: fakeAssertion({
      deviceId: OTHER_DEVICE_ID,
      tunnelInstanceId: IDS.tunnel,
    }),
    certificate_thumbprint_sha256: createHash('sha256').update(secondCertificateRaw).digest('hex'),
    device_id: OTHER_DEVICE_ID,
    remote_identity: `${IDS.tunnel}.${secondNonce}`,
  }, { certificateRaw: secondCertificateRaw }), duplicateHostnameCapture.response);
  const duplicateHostnameResponse = await duplicateHostnameCapture.completed;
  assert.equal(duplicateHostnameResponse.statusCode, 204);
  assert.equal(cache.snapshotForTest().count, 2);
  assert.deepEqual(cache.snapshotForTest().ikeIdentities, [
    ...FIRST_IKE.allowedIkeIdentities,
    ...SECOND_IKE.allowedIkeIdentities,
  ]);
  assert.equal(
    cache.snapshotForTest().ikeIdentities.some((identity) => identity.includes('client-pc-01')),
    false,
    'duplicate inventory hostnames must never become correlation identities',
  );
  await server.close();
});

test('network admission rejects a forwarded certificate identity header', async () => {
  const servers = [];
  const factory = (listener) => {
    const server = new FakeServer(listener);
    servers.push(server);
    return server;
  };
  const server = new StrongSwanAdmissionServer({
    config: {
      admissionSocketPath: '/run/secure-transmission-gateway-agent/admissions.sock',
      networkAdmission: {
        listenAddress: '127.0.0.1',
        listenPort: 9445,
        serverIdentity: 'vpn-gw-01.campus.internal',
        serverCertificateFile: '/run/credentials/admission.pem',
        serverKeyFile: '/run/credentials/admission.key',
        clientCaFile: '/run/credentials/client-ca.pem',
      },
    },
    gatewayId: 'vpn-gw-01',
    admissionCache: new AdmissionCache(),
    platform: 'linux',
    createHttpServerImplementation: factory,
    createHttpsServerImplementation: (_options, listener) => factory(listener),
    readProtectedFileImplementation: async () => 'test',
    mkdirImplementation: async () => {},
    chmodImplementation: async () => {},
    removeStaleSocketImplementation: async () => {},
    validateNetworkAdmissionCredentialsImplementation: () => {},
  });
  await server.listen();

  const certificateRaw = Buffer.alloc(512, 18);
  const capture = responseCapture();
  servers[1].listener(request({
    assertion: fakeAssertion(),
    device_id: IDS.device,
    remote_identity: `${IDS.tunnel}.${NONCE}`,
  }, {
    certificateRaw,
    forwardedThumbprint: createHash('sha256').update(certificateRaw).digest('hex'),
  }), capture.response);
  const response = await capture.completed;

  assert.equal(response.statusCode, 400);
  assert.match(response.body, /ADMISSION_FORWARDED_CERTIFICATE_FORBIDDEN/u);
  await server.close();
});
