import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { AdmissionCache, validateStrongSwanTransportEvidence } from '../src/admission-cache.mjs';
import { deviceCertificateIkeIdentities } from '../src/device-ike-identity.mjs';
import {
  decodeViciMessage,
  encodeViciMessage,
  encodeViciPacket,
  frameViciPacket,
  StrongSwanViciControl,
  strongSwanEventsFromViciEvent,
  strongSwanConnectEventFromVici,
  VICI_PACKET,
} from '../src/strongswan-vici-adapter.mjs';
import {
  createReadyAgent,
  fakeAssertion,
  IDS,
  NONCE,
  NONCE_2,
  THUMBPRINT,
  THUMBPRINT_2,
} from './helpers.mjs';

const DEVICE_IKE = deviceCertificateIkeIdentities(IDS.device, '11'.repeat(16));
const RENEWED_DEVICE_IKE = deviceCertificateIkeIdentities(IDS.device, '22'.repeat(16));
const UNCOMMISSIONED_IKE = deviceCertificateIkeIdentities(
  '66666666-6666-4666-8666-666666666666',
  '33'.repeat(16),
);

const STRONGSWAN_CONFIG = Object.freeze({
  viciSocketPath: '/run/charon.vici',
  viciSocketOwnerUid: 0,
  admissionSocketPath: '/run/secure-transmission-gateway-agent/admissions.sock',
  swanctlPath: '/usr/sbin/swanctl',
  xfrmInterfaceName: 'stxfrm0',
  xfrmInterfaceId: 1001,
  classicalSecurityProfileId: 'ikev2-classical-p384-aes256gcm-sha384-v1',
  pqcSecurityProfileId: 'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1',
  eventBlockTimeoutMs: 5000,
});

function childUpMessage({
  cid,
  kid,
  remoteIdentity = DEVICE_IKE.ikeIdentity,
  tunnelIp = '10.64.1.25',
} = {}) {
  return {
    up: 'yes',
    secureTransmission: {
      uniqueid: String(cid),
      version: '2',
      'remote-id': remoteIdentity,
      'initiator-spi': 'A'.repeat(16),
      'responder-spi': 'B'.repeat(16),
      'remote-vips': [tunnelIp],
      'child-sas': {
        [`child${kid}`]: {
          uniqueid: String(kid),
          'spi-in': 'C'.repeat(16),
          'spi-out': 'D'.repeat(16),
        },
      },
    },
  };
}

function childDownMessage({ cid, kid }) {
  return {
    up: 'no',
    secureTransmission: {
      uniqueid: String(cid),
      'child-sas': {
        [`child${kid}`]: {
          uniqueid: String(kid),
        },
      },
    },
  };
}

function fakeViciSocket() {
  const socket = new EventEmitter();
  socket.writes = [];
  socket.write = (chunk, callback) => {
    socket.writes.push(chunk);
    callback?.();
  };
  socket.destroy = () => {};
  return socket;
}

async function connectFakeViciControl(control, socket) {
  const connected = control.connect({ verifySocket: async () => {} });
  await new Promise((resolve) => setImmediate(resolve));
  socket.emit('data', frameViciPacket(encodeViciPacket(VICI_PACKET.EVENT_CONFIRM)));
  await new Promise((resolve) => setImmediate(resolve));
  socket.emit('data', frameViciPacket(encodeViciPacket(VICI_PACKET.EVENT_CONFIRM)));
  await connected;
}

function successfulSwanctlSpawn(calls) {
  return (path, args, options) => {
    calls.push({ path, args, options });
    const child = new EventEmitter();
    child.stderr = new EventEmitter();
    child.kill = () => {};
    queueMicrotask(() => child.emit('close', 0));
    return child;
  };
}

function emitLifecycle(socket, eventName, message) {
  socket.emit('data', frameViciPacket(encodeViciPacket(
    VICI_PACKET.EVENT,
    eventName,
    message,
  )));
}

test('strongSwan VICI event consumes exactly one cached admission and carries IKE evidence', () => {
  const cache = new AdmissionCache({
    clock: () => new Date('2026-07-23T05:00:00.000Z'),
  });
  const remoteIdentity = `${IDS.tunnel}.${NONCE}`;
  const observedIkeIdentity = DEVICE_IKE.ikeIdentity;
  cache.submit({
    remoteIdentity,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [observedIkeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });

  const event = strongSwanConnectEventFromVici({
    ikeSaId: 7,
    childSaId: 2,
    remoteIdentity: observedIkeIdentity,
    deviceId: IDS.device,
    ikeSpiI: 'A'.repeat(16),
    ikeSpiR: 'B'.repeat(16),
    negotiatedProposal: 'aes256gcm16-prfsha384-ecp384',
  }, cache, { strongSwan: STRONGSWAN_CONFIG });

  assert.equal(event.type, 'CONNECT');
  assert.equal(event.cid, 7);
  assert.equal(event.kid, 2);
  assert.equal(event.env.get('username'), remoteIdentity);
  assert.equal(event.env.get('ike_remote_identity'), observedIkeIdentity);
  assert.equal(event.env.get('tls_digest_sha256_0'), THUMBPRINT);
  assert.equal(event.tunnelIp, undefined);
  assert.equal(event.transport.protocol, 'strongswan-ikev2');
  assert.equal(event.transport.ikeSaId, '7');
  assert.equal(event.transport.childSaId, '2');
  assert.equal(event.transport.ikeSpiI, 'a'.repeat(16));
  assert.equal(event.transport.ikeSpiR, 'b'.repeat(16));
  assert.equal(event.transport.xfrmInterfaceName, 'stxfrm0');
  assert.equal(event.transport.xfrmInterfaceId, 1001);
  assert.equal(event.transport.securityProfileId, STRONGSWAN_CONFIG.classicalSecurityProfileId);
  assert.equal(cache.snapshotForTest().count, 0);

  assert.throws(
    () => strongSwanConnectEventFromVici({
      ikeSaId: 8,
      remoteIdentity: observedIkeIdentity,
    }, cache, { strongSwan: STRONGSWAN_CONFIG }),
    (error) => error.code === 'ADMISSION_NOT_FOUND',
  );
});

test('an observed XFRM interface mismatch is rejected before consuming admission', () => {
  const cache = new AdmissionCache();
  cache.submit({
    remoteIdentity: `${IDS.tunnel}.${NONCE}`,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });

  assert.throws(() => strongSwanConnectEventFromVici({
    ikeSaId: 7,
    childSaId: 2,
    remoteIdentity: DEVICE_IKE.ikeIdentity,
    xfrmInterfaceId: 1002,
  }, cache, { strongSwan: STRONGSWAN_CONFIG }), {
    code: 'STRONGSWAN_XFRM_INTERFACE_MISMATCH',
  });
  assert.equal(cache.snapshotForTest().count, 1);

  const admitted = strongSwanConnectEventFromVici({
    ikeSaId: 7,
    childSaId: 2,
    remoteIdentity: DEVICE_IKE.ikeIdentity,
    xfrmInterfaceId: 1001,
  }, cache, { strongSwan: STRONGSWAN_CONFIG });
  assert.equal(admitted.transport.xfrmInterfaceId, 1001);
});

test('strongSwan VICI codec round-trips nested lifecycle messages', () => {
  const message = {
    up: 'yes',
    secureTransmission: {
      uniqueid: '7',
      version: '2',
      'remote-id': `${IDS.tunnel}.${NONCE}`,
      'initiator-spi': 'A'.repeat(16),
      'responder-spi': 'B'.repeat(16),
      'remote-vips': ['10.64.1.25'],
      'child-sas': {
        child1: {
          uniqueid: '2',
          protocol: 'ESP',
          'spi-in': 'C'.repeat(16),
          'spi-out': 'D'.repeat(16),
          'if-id-in': '000003e9',
        },
      },
    },
  };

  assert.deepEqual(decodeViciMessage(encodeViciMessage(message)), message);
});

test('VICI KEM negotiation cannot invent downgrade-rejection proof or consume admission', () => {
  const cache = new AdmissionCache({
    clock: () => new Date('2026-07-23T05:00:00.000Z'),
  });
  const remoteIdentity = `${IDS.tunnel}.${NONCE}`;
  cache.submit({
    remoteIdentity,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });

  const message = {
      up: 'yes',
      secureTransmission: {
        uniqueid: '7',
        version: '2',
        // Windows selects its authenticated machine-certificate IKE identity;
        // it is deliberately different from the assertion nonce binding.
        'remote-id': DEVICE_IKE.ikeIdentity,
        'remote-cert-sha256': THUMBPRINT,
        'initiator-spi': 'A'.repeat(16),
        'responder-spi': 'B'.repeat(16),
        'encr-alg': 'AES_GCM_16',
        'encr-keysize': '256',
        'prf-alg': 'PRF_HMAC_SHA2_384',
        'dh-group': 'CURVE_25519',
        ake1: 'ML_KEM_768',
        'remote-vips': ['2001:db8::25', '10.64.1.25'],
        'child-sas': {
          child1: {
            uniqueid: '2',
            protocol: 'ESP',
            'encr-alg': 'AES_GCM_16',
            'encr-keysize': '256',
            'spi-in': 'C'.repeat(16),
            'spi-out': 'D'.repeat(16),
            'if-id-in': '000003e9',
          },
        },
      },
    };
  assert.throws(() => strongSwanEventsFromViciEvent(
    'child-updown', message, cache, { strongSwan: STRONGSWAN_CONFIG },
  ), {
    code: 'INVALID_STRONGSWAN_TRANSPORT_EVIDENCE',
  });
  assert.equal(cache.snapshotForTest().count, 1);

  // A classical event remains usable, with observed proposal metadata kept
  // separate from any claim of hybrid acceptance.
  delete message.secureTransmission.ake1;
  message.secureTransmission['dh-group'] = 'ECP_384';
  const [event] = strongSwanEventsFromViciEvent(
    'child-updown', message, cache, { strongSwan: STRONGSWAN_CONFIG },
  );

  assert.equal(event.type, 'CONNECT');
  assert.equal(event.tunnelIp, '10.64.1.25');
  assert.equal(event.transport.pqc.profile, 'classical');
  assert.equal(event.transport.pqc.additionalKeyExchange, null);
  assert.equal(event.transport.pqc.downgradeRejected, false);
  assert.equal(event.transport.securityProfileId, STRONGSWAN_CONFIG.classicalSecurityProfileId);
  assert.match(event.transport.negotiatedProposal, /ecp_384/u);
  assert.equal(event.env.get('username'), remoteIdentity);
  assert.equal(event.env.get('ike_remote_identity'), DEVICE_IKE.ikeIdentity);
  assert.equal(cache.snapshotForTest().count, 0);
});

test('strongSwan VICI correlation consumes only a certificate-derived authenticated IKE identity', () => {
  const cache = new AdmissionCache({
    clock: () => new Date('2026-07-23T05:00:00.000Z'),
  });
  const assertionIdentity = `${IDS.tunnel}.${NONCE}`;
  cache.submit({
    remoteIdentity: assertionIdentity,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });

  assert.throws(
    () => strongSwanConnectEventFromVici({
      ikeSaId: 8,
      remoteIdentity: UNCOMMISSIONED_IKE.ikeIdentity,
    }, cache, { strongSwan: STRONGSWAN_CONFIG }),
    (error) => error.code === 'ADMISSION_NOT_FOUND',
  );
  assert.equal(cache.snapshotForTest().count, 1);

  const event = strongSwanConnectEventFromVici({
    ikeSaId: 9,
    remoteIdentity: DEVICE_IKE.ikeIdentity,
  }, cache, { strongSwan: STRONGSWAN_CONFIG });
  assert.equal(event.env.get('username'), assertionIdentity);
  assert.equal(cache.snapshotForTest().count, 0);
});

test('admission cache permits only one pending assertion per client certificate', () => {
  const cache = new AdmissionCache({
    clock: () => new Date('2026-07-23T05:00:00.000Z'),
  });
  cache.submit({
    remoteIdentity: `${IDS.tunnel}.${NONCE}`,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });

  const differentNonce = Buffer.alloc(32, 91).toString('base64url');
  assert.throws(
    () => cache.submit({
      remoteIdentity: `${IDS.tunnel}.${differentNonce}`,
      certificateThumbprint: THUMBPRINT,
      allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
      assertion: fakeAssertion(),
      deviceId: IDS.device,
    }),
    (error) => error.code === 'DUPLICATE_ADMISSION',
  );
  assert.equal(cache.snapshotForTest().count, 1);
});

test('admission cache rejects ambiguous IKE identity mappings across certificates', () => {
  const cache = new AdmissionCache({
    clock: () => new Date('2026-07-23T05:00:00.000Z'),
  });
  cache.submit({
    remoteIdentity: `${IDS.tunnel}.${NONCE}`,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });
  const differentNonce = Buffer.alloc(32, 92).toString('base64url');
  assert.throws(
    () => cache.submit({
      remoteIdentity: `${IDS.tunnel}.${differentNonce}`,
      certificateThumbprint: 'cd'.repeat(32),
      allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
      assertion: fakeAssertion(),
      deviceId: IDS.device,
    }),
    (error) => error.code === 'AMBIGUOUS_ADMISSION_IKE_IDENTITY',
  );
  assert.equal(cache.snapshotForTest().count, 1);
});

test('a racing or renewed certificate cannot consume another certificate generation admission', () => {
  const cache = new AdmissionCache({
    clock: () => new Date('2026-07-23T05:00:00.000Z'),
  });
  cache.submit({
    remoteIdentity: `${IDS.tunnel}.${NONCE}`,
    certificateThumbprint: THUMBPRINT_2,
    allowedIkeIdentities: [RENEWED_DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });

  assert.throws(
    () => strongSwanConnectEventFromVici({
      ikeSaId: 21,
      remoteIdentity: RENEWED_DEVICE_IKE.ikeIdentity,
      certificateThumbprint: THUMBPRINT,
    }, cache, { strongSwan: STRONGSWAN_CONFIG }),
    (error) => error.code === 'ADMISSION_CERTIFICATE_MISMATCH',
  );
  assert.equal(cache.snapshotForTest().count, 1, 'fingerprint mismatch must not consume the admission');

  assert.throws(
    () => strongSwanConnectEventFromVici({
      ikeSaId: 22,
      remoteIdentity: DEVICE_IKE.ikeIdentity,
      certificateThumbprint: THUMBPRINT,
    }, cache, { strongSwan: STRONGSWAN_CONFIG }),
    (error) => error.code === 'ADMISSION_NOT_FOUND',
  );
  assert.equal(cache.snapshotForTest().count, 1, 'old certificate identity must not consume renewal');

  const event = strongSwanConnectEventFromVici({
    ikeSaId: 23,
    remoteIdentity: RENEWED_DEVICE_IKE.ikeIdentity,
    certificateThumbprint: THUMBPRINT_2,
  }, cache, { strongSwan: STRONGSWAN_CONFIG });
  assert.equal(event.env.get('tls_digest_sha256_0'), THUMBPRINT_2);
  assert.equal(cache.snapshotForTest().count, 0);
});

test('strongSwan child-updown down maps to a disconnect event', () => {
  const [event] = strongSwanEventsFromViciEvent(
    'child-updown',
    {
      secureTransmission: {
        uniqueid: '7',
      },
    },
    new AdmissionCache(),
    { strongSwan: STRONGSWAN_CONFIG },
  );

  assert.deepEqual({
    type: event.type,
    cid: event.cid,
    kid: event.kid,
    envSize: event.env.size,
  }, {
    type: 'DISCONNECT',
    cid: 7,
    kid: 0,
    envSize: 0,
  });
});

test('strongSwan transport evidence forbids hybrid PQC claims without RFC 9370 additional key exchange', () => {
  assert.throws(
    () => validateStrongSwanTransportEvidence({
      ikeSaId: '9',
      securityProfileId: STRONGSWAN_CONFIG.pqcSecurityProfileId,
      pqc: {
        profile: 'hybrid-pqc',
        additionalKeyExchange: null,
        downgradeRejected: true,
      },
    }),
    (error) => error.code === 'INVALID_STRONGSWAN_TRANSPORT_EVIDENCE',
  );
  assert.equal(validateStrongSwanTransportEvidence({
    ikeSaId: '9',
    negotiatedProposal: 'aes_gcm_16_256-curve_25519',
    securityProfileId: STRONGSWAN_CONFIG.pqcSecurityProfileId,
    pqc: {
      profile: 'hybrid-pqc',
      additionalKeyExchange: 'ML-KEM-768',
      downgradeRejected: true,
    },
  }).pqc.additionalKeyExchange, 'ML-KEM-768');
});

test('strongSwan control terminates IKE SAs through swanctl without a shell', async () => {
  const calls = [];
  const spawnImplementation = (path, args, options) => {
    calls.push({ path, args, options });
    const child = new EventEmitter();
    child.stderr = new EventEmitter();
    child.kill = () => {};
    queueMicrotask(() => child.emit('close', 0));
    return child;
  };
  const control = new StrongSwanViciControl({
    config: STRONGSWAN_CONFIG,
    admissionCache: new AdmissionCache(),
    onEvent: assert.fail,
    onFatal: assert.fail,
    spawnImplementation,
  });

  await control.kill(77);

  assert.deepEqual(calls, [{
    path: '/usr/sbin/swanctl',
    args: ['--terminate', '--ike-id', '77', '--uri', 'unix:///run/charon.vici'],
    options: {
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'ignore', 'pipe'],
      cwd: '/',
      env: {
        PATH: '/usr/sbin:/usr/bin:/sbin:/bin',
        LANG: 'C',
        LC_ALL: 'C',
        TZ: 'UTC',
      },
    },
  }]);
});

test('strongSwan termination uses the commissioned non-default VICI socket', async () => {
  const calls = [];
  const control = new StrongSwanViciControl({
    config: { ...STRONGSWAN_CONFIG, viciSocketPath: '/run/site-gateway/charon.vici' },
    admissionCache: new AdmissionCache(),
    onEvent: assert.fail,
    onFatal: assert.fail,
    spawnImplementation: successfulSwanctlSpawn(calls),
  });

  await control.kill(77);

  assert.deepEqual(calls[0].args, [
    '--terminate', '--ike-id', '77',
    '--uri', 'unix:///run/site-gateway/charon.vici',
  ]);
  assert.equal(calls[0].options.cwd, '/');
  assert.equal(calls[0].options.env.STRONGSWAN_CONF, undefined);
  assert.equal(calls[0].options.env.SWANCTL_DIR, undefined);
  assert.equal(calls[0].options.env.LD_PRELOAD, undefined);
});

test('strongSwan control registers live VICI events and dispatches fragmented child-updown frames', async () => {
  const cache = new AdmissionCache({
    clock: () => new Date('2026-07-23T05:00:00.000Z'),
  });
  const remoteIdentity = `${IDS.tunnel}.${NONCE}`;
  cache.submit({
    remoteIdentity,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });
  const socket = new EventEmitter();
  socket.writes = [];
  socket.write = (chunk, callback) => {
    socket.writes.push(chunk);
    callback?.();
  };
  socket.destroy = () => {};
  const events = [];
  const control = new StrongSwanViciControl({
    config: STRONGSWAN_CONFIG,
    admissionCache: cache,
    onEvent: (event) => {
      events.push(event);
    },
    onFatal: assert.fail,
    createConnectionImplementation: () => {
      queueMicrotask(() => socket.emit('connect'));
      return socket;
    },
  });

  const connected = control.connect({ verifySocket: async () => {} });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(socket.writes.length, 1);
  socket.emit('data', frameViciPacket(encodeViciPacket(VICI_PACKET.EVENT_CONFIRM)));
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(socket.writes.length, 2);
  socket.emit('data', frameViciPacket(encodeViciPacket(VICI_PACKET.EVENT_CONFIRM)));
  await connected;

  const lifecycleFrame = frameViciPacket(encodeViciPacket(
    VICI_PACKET.EVENT,
    'child-updown',
    {
      up: 'yes',
      secureTransmission: {
        uniqueid: '7',
        version: '2',
        'remote-id': DEVICE_IKE.ikeIdentity,
        'initiator-spi': 'A'.repeat(16),
        'responder-spi': 'B'.repeat(16),
        'remote-vips': ['10.64.1.25'],
        'child-sas': {
          child1: {
            uniqueid: '2',
            'spi-in': 'C'.repeat(16),
            'spi-out': 'D'.repeat(16),
          },
        },
      },
    },
  ));
  socket.emit('data', lifecycleFrame.subarray(0, 5));
  socket.emit('data', lifecycleFrame.subarray(5));
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(events.length, 1);
  assert.equal(events[0].type, 'CONNECT');
  assert.equal(events[0].tunnelIp, '10.64.1.25');

  await control.authorize(7, 2, '10.64.1.25', '255.255.255.0', () => true);
  assert.equal(events[1].type, 'ESTABLISHED');
  assert.equal(events[1].cid, 7);
  assert.equal(events[1].kid, 2);
});

test('unadmitted child-up flood is terminated without making the VICI adapter fatal', async () => {
  const cache = new AdmissionCache();
  const socket = fakeViciSocket();
  const events = [];
  const fatals = [];
  const denials = [];
  const swanctlCalls = [];
  const control = new StrongSwanViciControl({
    config: STRONGSWAN_CONFIG,
    admissionCache: cache,
    onEvent: (event) => events.push(event),
    onFatal: (error) => fatals.push(error),
    onDenied: (denial) => denials.push(denial),
    spawnImplementation: successfulSwanctlSpawn(swanctlCalls),
    createConnectionImplementation: () => {
      queueMicrotask(() => socket.emit('connect'));
      return socket;
    },
  });
  await connectFakeViciControl(control, socket);

  for (const cid of [101, 102, 103, 104]) {
    emitLifecycle(socket, 'child-updown', childUpMessage({ cid, kid: 2 }));
  }
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(events.length, 0, 'an unadmitted SA must not reach broker/firewall authorization');
  assert.equal(fatals.length, 0, 'peer-triggered admission misses must not close VICI');
  assert.deepEqual(
    swanctlCalls.map((call) => call.args),
    [101, 102, 103, 104].map((cid) => [
      '--terminate', '--ike-id', String(cid), '--uri', 'unix:///run/charon.vici',
    ]),
  );
  assert.equal(
    denials.filter((item) => item.terminationStatus === 'requested').length,
    4,
  );
  assert.ok(denials
    .filter((item) => item.terminationStatus === 'requested')
    .every((item) => item.reason === 'admission_not_found'));
  assert.equal(control.snapshotForTest().correlationCount, 0);

  const remoteIdentity = `${IDS.tunnel}.${NONCE}`;
  cache.submit({
    remoteIdentity,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });
  emitLifecycle(socket, 'child-updown', childUpMessage({ cid: 105, kid: 2 }));
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(fatals.length, 0);
  assert.equal(events.length, 1, 'a later admitted SA must still be processed');
  assert.equal(events[0].type, 'CONNECT');
  assert.equal(events[0].env.get('username'), remoteIdentity);
});

test('expired and replayed child-up events fail closed without restarting the adapter', async () => {
  let now = Date.parse('2026-07-23T05:00:00.000Z');
  const cache = new AdmissionCache({
    clock: () => new Date(now),
    ttlMs: 1000,
  });
  const socket = fakeViciSocket();
  const events = [];
  const fatals = [];
  const denials = [];
  const swanctlCalls = [];
  const control = new StrongSwanViciControl({
    config: STRONGSWAN_CONFIG,
    admissionCache: cache,
    onEvent: (event) => events.push(event),
    onFatal: (error) => fatals.push(error),
    onDenied: (denial) => denials.push(denial),
    spawnImplementation: successfulSwanctlSpawn(swanctlCalls),
    createConnectionImplementation: () => {
      queueMicrotask(() => socket.emit('connect'));
      return socket;
    },
  });
  await connectFakeViciControl(control, socket);

  cache.submit({
    remoteIdentity: `${IDS.tunnel}.${NONCE}`,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });
  now += 1001;
  emitLifecycle(socket, 'child-updown', childUpMessage({ cid: 201, kid: 2 }));
  await new Promise((resolve) => setImmediate(resolve));

  cache.submit({
    remoteIdentity: `${IDS.tunnel}.${NONCE}`,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });
  const admitted = childUpMessage({ cid: 202, kid: 2 });
  emitLifecycle(socket, 'child-updown', admitted);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(events.length, 1);

  emitLifecycle(socket, 'child-updown', admitted);
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(fatals.length, 0);
  assert.equal(events.length, 1, 'replay must not create a second broker authorization');
  assert.deepEqual(
    swanctlCalls.map((call) => call.args),
    [
      ['--terminate', '--ike-id', '201', '--uri', 'unix:///run/charon.vici'],
      ['--terminate', '--ike-id', '202', '--uri', 'unix:///run/charon.vici'],
    ],
  );
  assert.ok(denials.some((item) => item.cid === 201 && item.reason === 'admission_not_found'));
  assert.ok(denials.some((item) => item.cid === 202 && item.reason === 'child_event_replayed'));
  assert.equal(control.snapshotForTest().correlationCount, 0);
});

test('established IKE correlation accepts subsequent CHILD_SA rekeys without disconnecting firewall state', async () => {
  const cache = new AdmissionCache();
  cache.submit({
    remoteIdentity: `${IDS.tunnel}.${NONCE}`,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });
  const socket = fakeViciSocket();
  const events = [];
  const fatals = [];
  const denials = [];
  const swanctlCalls = [];
  const control = new StrongSwanViciControl({
    config: STRONGSWAN_CONFIG,
    admissionCache: cache,
    onEvent: (event) => events.push(event),
    onFatal: (error) => fatals.push(error),
    onDenied: (denial) => denials.push(denial),
    spawnImplementation: successfulSwanctlSpawn(swanctlCalls),
    createConnectionImplementation: () => {
      queueMicrotask(() => socket.emit('connect'));
      return socket;
    },
  });
  await connectFakeViciControl(control, socket);

  emitLifecycle(socket, 'child-updown', childUpMessage({ cid: 301, kid: 2 }));
  await new Promise((resolve) => setImmediate(resolve));
  await control.authorize(301, 2, '10.64.1.25', '255.255.255.0', () => true);
  assert.deepEqual(events.map((event) => event.type), ['CONNECT', 'ESTABLISHED']);

  emitLifecycle(socket, 'child-updown', childUpMessage({ cid: 301, kid: 3 }));
  emitLifecycle(socket, 'child-updown', childDownMessage({ cid: 301, kid: 2 }));
  emitLifecycle(socket, 'child-updown', childUpMessage({ cid: 301, kid: 4 }));
  emitLifecycle(socket, 'child-updown', childDownMessage({ cid: 301, kid: 3 }));
  await new Promise((resolve) => setImmediate(resolve));

  assert.deepEqual(events.map((event) => event.type), ['CONNECT', 'ESTABLISHED']);
  assert.equal(fatals.length, 0);
  assert.equal(denials.length, 0);
  assert.equal(swanctlCalls.length, 0);
  assert.deepEqual(control.snapshotForTest(), {
    correlationCount: 1,
    correlations: [{
      cid: 301,
      state: 'established',
      tunnelIp: '10.64.1.25',
      activeChildSaIds: [4],
      recentChildSaIds: [2, 3, 4],
    }],
    rejectedTerminationCount: 0,
  });

  emitLifecycle(socket, 'ike-updown', {
    up: 'no',
    secureTransmission: { uniqueid: '301' },
  });
  await new Promise((resolve) => setImmediate(resolve));
  assert.deepEqual(events.map((event) => event.type), ['CONNECT', 'ESTABLISHED', 'DISCONNECT']);
  assert.equal(control.snapshotForTest().correlationCount, 0);
});

test('established-SA correlation capacity is bounded and overflow remains unredeemed', async () => {
  const cache = new AdmissionCache();
  cache.submit({
    remoteIdentity: `${IDS.tunnel}.${NONCE}`,
    certificateThumbprint: THUMBPRINT,
    allowedIkeIdentities: [DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion(),
    deviceId: IDS.device,
  });
  cache.submit({
    remoteIdentity: `${IDS.tunnel2}.${NONCE_2}`,
    certificateThumbprint: THUMBPRINT_2,
    allowedIkeIdentities: [RENEWED_DEVICE_IKE.ikeIdentity],
    assertion: fakeAssertion({ tunnelInstanceId: IDS.tunnel2 }),
    deviceId: IDS.device,
  });
  const socket = fakeViciSocket();
  const events = [];
  const fatals = [];
  const denials = [];
  const swanctlCalls = [];
  const control = new StrongSwanViciControl({
    config: STRONGSWAN_CONFIG,
    admissionCache: cache,
    onEvent: (event) => events.push(event),
    onFatal: (error) => fatals.push(error),
    onDenied: (denial) => denials.push(denial),
    maximumCorrelatedIkeSas: 1,
    spawnImplementation: successfulSwanctlSpawn(swanctlCalls),
    createConnectionImplementation: () => {
      queueMicrotask(() => socket.emit('connect'));
      return socket;
    },
  });
  await connectFakeViciControl(control, socket);

  emitLifecycle(socket, 'child-updown', childUpMessage({ cid: 401, kid: 2 }));
  await new Promise((resolve) => setImmediate(resolve));
  await control.authorize(401, 2, '10.64.1.25', '255.255.255.0', () => true);
  emitLifecycle(socket, 'child-updown', childUpMessage({
    cid: 402,
    kid: 2,
    remoteIdentity: RENEWED_DEVICE_IKE.ikeIdentity,
    tunnelIp: '10.64.1.26',
  }));
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(fatals.length, 0);
  assert.deepEqual(events.map((event) => event.type), ['CONNECT', 'ESTABLISHED']);
  assert.equal(cache.snapshotForTest().count, 1, 'overflow admission must remain unconsumed');
  assert.ok(denials.some((item) =>
    item.cid === 402
    && item.reason === 'correlation_capacity_exceeded'
    && item.terminationStatus === 'requested'));
  assert.deepEqual(swanctlCalls.map((call) => call.args), [
    ['--terminate', '--ike-id', '402', '--uri', 'unix:///run/charon.vici'],
  ]);
  assert.equal(control.snapshotForTest().correlationCount, 1);
});

for (const action of ['applied', 'disconnect', 'late', 'replayed', 'wrong-epoch', 'wrong-digest', 'wrong-generation']) {
  test('IKE evidence waits for broker, exact installation and live correlation: ' + action, async () => {
    const cache = new AdmissionCache();
    const admissionIdentity = IDS.tunnel + '.' + NONCE;
    const claim = () => cache.claimEvidence({ admissionIdentity, certificateThumbprint: THUMBPRINT, deviceId: IDS.device });
    const denied = () => assert.throws(claim, { code: 'ADMISSION_EVIDENCE_NOT_FOUND' });
    cache.submit({ remoteIdentity: admissionIdentity, certificateThumbprint: THUMBPRINT,
      allowedIkeIdentities: [DEVICE_IKE.ikeIdentity], assertion: fakeAssertion(), deviceId: IDS.device });
    let context, connected;
    const socket = fakeViciSocket();
    const control = new StrongSwanViciControl({
      config: STRONGSWAN_CONFIG, admissionCache: cache,
      onEvent(event) {
        const result = context.agent.handleNotification(event);
        if (event.type === 'CONNECT') connected = result;
        return result;
      },
      onFatal: assert.fail, spawnImplementation: successfulSwanctlSpawn([]),
      createConnectionImplementation() {
        queueMicrotask(() => socket.emit('connect'));
        return socket;
      },
    });
    context = await createReadyAgent({ management: control });
    await connectFakeViciControl(control, socket);
    const redeem = context.broker.redeem.bind(context.broker);
    context.broker.redeem = async input => {
      denied();
      return redeem(input);
    };
    const reader = context.policyAcknowledgement;
    const read = reader.read.bind(reader);
    const waiting = Promise.withResolvers();
    const resume = Promise.withResolvers();
    reader.read = async expected => {
      waiting.resolve();
      await resume.promise;
      const result = await read(expected);
      if (action === 'replayed') return read(reader.reads[0]);
      if (action === 'wrong-epoch') result.policyEpoch++;
      if (action === 'wrong-digest') result.policyPayloadSha256 = '0'.repeat(64);
      if (action === 'wrong-generation') result.generation++;
      return result;
    };
    try {
      emitLifecycle(socket, 'child-updown', childUpMessage({ cid: 7, kid: 2 }));
      assert.ok(connected);
      await Promise.race([waiting.promise, connected.then(() => assert.fail('no install attempted'))]);
      denied();
      assert.equal(context.broker.redeems.length, 1);
      if (action === 'disconnect') emitLifecycle(socket, 'ike-updown', { up: 'no', tunnel: { uniqueid: '7' } });
      if (action === 'late') context.advance(181000);
      resume.resolve();
      await connected;
      if (action === 'applied') {
        assert.equal(context.agent.snapshotForTest().sessions[0].phase, 'established');
        assert.equal(claim().deviceId, IDS.device);
      } else {
        assert.equal(context.agent.snapshotForTest().sessions.length, 0);
        assert.equal(context.broker.terminations.length, 1);
      }
      denied();
    } finally {
      resume.resolve();
      control.close();
    }
  });
}
