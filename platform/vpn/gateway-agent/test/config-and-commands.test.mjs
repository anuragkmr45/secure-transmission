import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import {
  mkdtemp,
  rm,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { validateConfig } from '../src/config.mjs';
import {
  loadManagementPasswordFile,
  OpenVpnManagementClient,
  quoteManagementArgument,
} from '../src/management-client.mjs';
import {
  isUnsafeProtectedFileMetadata,
  readProtectedFile,
} from '../src/protected-file.mjs';
import { testConfig } from './helpers.mjs';

test('accepts a strict strongSwan production configuration and quarantines legacy management config', () => {
  const config = testConfig();
  assert.equal(config.tunnelTransport, 'strongswan-ikev2');
  assert.equal(config.management, null);
  assert.equal(config.strongSwan.viciSocketPath, '/run/charon.vici');
  assert.equal(config.strongSwan.xfrmInterfaceName, 'stxfrm0');

  const raw = JSON.parse(readFileSync(
    new URL('../config.example.json', import.meta.url),
    'utf8',
  ));
  delete raw.strongSwan;
  raw.management = {
    socketPath: '/run/openvpn/gateway.sock',
    socketOwnerUid: 997,
    passwordFile: '/run/credentials/management-password',
    blockTimeoutMs: 5000,
    host: '127.0.0.1',
  };
  assert.throws(() => validateConfig(raw), /management\.host is not supported/u);
});

test('network admission configuration pins a strict IPv4 TLS listener and credential files', () => {
  const raw = JSON.parse(readFileSync(
    new URL('../config.example.json', import.meta.url),
    'utf8',
  ));
  const config = validateConfig(raw);
  assert.equal(config.strongSwan.networkAdmission.listenPort, 9445);
  assert.equal(config.strongSwan.networkAdmission.listenAddress, '0.0.0.0');
  assert.equal(
    config.strongSwan.networkAdmission.serverIdentity,
    'vpn-gw-01.campus.internal',
  );

  for (const mutate of [
    (value) => { value.listenAddress = 'localhost'; },
    (value) => { value.listenPort = 0; },
    (value) => { value.serverIdentity = '*.campus.internal'; },
    (value) => { value.serverIdentity = '999.1.1.1'; },
    (value) => { value.serverKeyFile = 'relative.key'; },
    (value) => { value.forwardedCertificateHeader = 'x-client-cert'; },
  ]) {
    const invalid = structuredClone(raw);
    mutate(invalid.strongSwan.networkAdmission);
    assert.throws(() => validateConfig(invalid), /networkAdmission|IPv4/u);
  }

  const reusedCredential = structuredClone(raw);
  reusedCredential.strongSwan.networkAdmission.clientCaFile =
    reusedCredential.broker.caFile;
  assert.throws(
    () => validateConfig(reusedCredential),
    /must not reuse the credential file/u,
  );
});

test('requires HTTPS broker base, fixed API path, and canonical gateway pool', () => {
  for (const mutate of [
    (raw) => { raw.broker.baseUrl = 'http://broker.internal/api/v1/'; },
    (raw) => { raw.broker.baseUrl = 'https://broker.internal/other/'; },
    (raw) => { raw.broker.serverName = 'other-broker.internal'; },
    (raw) => { raw.pool.cidr = '10.64.1.1/24'; },
    (raw) => { raw.pool.serverIp = '10.65.1.1'; },
  ]) {
    const raw = structuredClone(testConfig());
    mutate(raw);
    assert.throws(() => validateConfig(raw));
  }
  const uppercaseHost = JSON.parse(readFileSync(
    new URL('../config.example.json', import.meta.url),
    'utf8',
  ));
  uppercaseHost.broker.baseUrl = 'https://BROKER.INTERNAL/api/v1/';
  uppercaseHost.broker.serverName = 'Broker.Internal';
  assert.equal(validateConfig(uppercaseHost).broker.serverName, 'broker.internal');
});

test('policy delivery configuration pins one bounded inbox and meaningful staleness', () => {
  const example = JSON.parse(readFileSync(
    new URL('../config.example.json', import.meta.url),
    'utf8',
  ));
  const config = validateConfig(example);
  assert.equal(
    config.policyDelivery.inboxFile,
    '/run/secure-transmission-gateway-agent/gateway-policy.json',
  );
  assert.equal(config.policyDelivery.pollIntervalMs, 3000);
  assert.equal(
    config.policyDelivery.acknowledgement.file,
    '/run/secure-transmission/firewall-apply-ack.json',
  );
  assert.equal(config.policyDelivery.acknowledgement.signedEnvelopeV2.mode, 'ga');
  assert.equal(
    config.policyDelivery.acknowledgement.signedEnvelopeV2.mlDsa65ProviderCommand,
    '["/usr/local/bin/st-ml-dsa65-provider"]',
  );
  assert.deepEqual(
    config.policyDelivery.acknowledgement.signedEnvelopeV2.acceptedMlDsa65KeyIds,
    ['vpn-gw-01-firewall-ack-ml-dsa65-2026-a'],
  );
  assert.equal(
    config.policyDelivery.acknowledgement.signedEnvelopeV2.minimumGenerationExclusive,
    0,
  );
  assert.equal(config.runtimeHeartbeat.intervalMs, 5000);
  assert.equal(config.runtimeHeartbeat.maximumLeaseMs, 20_000);
  assert.equal(config.runtimeHeartbeat.maximumSessions, 100);
  assert.equal(config.maxConcurrentAuthorizations, 100);
  for (const mutate of [
    (raw) => { raw.policyDelivery.inboxFile = '/run/other/gateway-policy.json'; },
    (raw) => { raw.policyDelivery.inboxFile = '/run/secure-transmission-gateway-agent/nested/policy.json'; },
    (raw) => { raw.policyDelivery.maxStalenessMs = raw.policyDelivery.pollIntervalMs; },
    (raw) => { raw.policyDelivery.maximumResponseBytes = 20_000_001; },
    (raw) => {
      raw.policyDelivery.acknowledgement.file =
        '/run/secure-transmission-gateway-agent/forged-ack.json';
    },
    (raw) => {
      raw.policyDelivery.acknowledgement.maximumStalenessMs =
        raw.policyDelivery.acknowledgement.pollIntervalMs * 2;
    },
    (raw) => {
      raw.policyDelivery.acknowledgement.signedEnvelopeV2.mode = 'legacy';
    },
    (raw) => {
      raw.policyDelivery.acknowledgement.signedEnvelopeV2.mlDsa65ProviderCommand =
        '/usr/local/bin/st-ml-dsa65-provider';
    },
    (raw) => {
      raw.policyDelivery.acknowledgement.signedEnvelopeV2.acceptedMlDsa65KeyIds = [];
    },
    (raw) => {
      delete raw.policyDelivery.acknowledgement;
    },
    (raw) => {
      raw.runtimeHeartbeat.maximumLeaseMs =
        raw.runtimeHeartbeat.intervalMs;
    },
    (raw) => {
      raw.runtimeHeartbeat.maximumSessions = 254;
    },
    (raw) => {
      raw.maxConcurrentAuthorizations =
        raw.runtimeHeartbeat.maximumSessions + 1;
    },
  ]) {
    const invalid = structuredClone(example);
    mutate(invalid);
    assert.throws(
      () => validateConfig(invalid),
      /(?:policyDelivery|runtimeHeartbeat|maxConcurrentAuthorizations|signedEnvelopeV2)/u,
    );
  }
});

test('systemd coupling orders strongSwan behind the firewall and grants read-only inbox access', () => {
  const agentUnit = readFileSync(
    new URL('../deploy/secure-transmission-gateway-agent.service', import.meta.url),
    'utf8',
  );
  const strongSwanDropIn = readFileSync(
    new URL(
      '../deploy/strongswan.service.d/20-gateway-agent-coupling.conf',
      import.meta.url,
    ),
    'utf8',
  );
  const firewallDropIn = readFileSync(
    new URL(
      '../deploy/secure-transmission-firewall.service.d/20-gateway-policy-inbox.conf',
      import.meta.url,
    ),
    'utf8',
  );
  assert.match(agentUnit, /Requires=.*secure-transmission-firewall\.service/u);
  assert.match(agentUnit, /BindsTo=.*secure-transmission-firewall\.service/u);
  assert.match(agentUnit, /User=st-gateway-agent/u);
  assert.match(agentUnit, /Group=st-gateway-agent/u);
  assert.match(agentUnit, /RuntimeDirectory=secure-transmission-gateway-agent/u);
  assert.match(agentUnit, /SupplementaryGroups=.*st-firewall-ack/u);
  assert.match(agentUnit, /firewall-ack-keyring\.json/u);
  assert.match(
    agentUnit,
    /LoadCredential=admission-server-cert\.pem:\/etc\/secure-transmission\/pki\/admission\/vpn-gw-01\.pem/u,
  );
  assert.match(
    agentUnit,
    /LoadCredential=admission-server-key\.pem:\/etc\/secure-transmission\/pki\/admission\/private\/vpn-gw-01\.key/u,
  );
  assert.match(
    agentUnit,
    /LoadCredential=admission-client-ca\.pem:\/etc\/secure-transmission\/pki\/device-client-ca\.pem/u,
  );
  assert.match(agentUnit, /strongswan\.service/u);
  assert.doesNotMatch(agentUnit, /openvpn/u);
  assert.match(strongSwanDropIn, /After=secure-transmission-firewall\.service/u);
  assert.match(strongSwanDropIn, /Before=secure-transmission-gateway-agent\.service/u);
  assert.doesNotMatch(strongSwanDropIn, /After=.*secure-transmission-gateway-agent\.service/u);
  assert.match(strongSwanDropIn, /BindsTo=.*secure-transmission-firewall\.service/u);
  assert.match(
    firewallDropIn,
    /--snapshot \/run\/secure-transmission-gateway-agent\/gateway-policy\.json/u,
  );
  assert.match(firewallDropIn, /SupplementaryGroups=st-gateway-agent/u);
});

function fakeProtectedMetadata(overrides = {}) {
  return {
    dev: 1,
    ino: 2,
    mode: 0o100600,
    size: 128,
    uid: 10001,
    isFile: () => true,
    isSymbolicLink: () => false,
    ...overrides,
  };
}

test('protected credential loader revalidates private opened-file metadata', async () => {
  assert.equal(
    isUnsafeProtectedFileMetadata(fakeProtectedMetadata(), {
      platform: 'linux',
      effectiveUid: 10001,
    }),
    false,
  );
  assert.equal(
    isUnsafeProtectedFileMetadata(
      fakeProtectedMetadata({ mode: 0o100620 }),
      {
        platform: 'linux',
        effectiveUid: 10001,
      },
    ),
    true,
  );
  assert.equal(
    isUnsafeProtectedFileMetadata(
      fakeProtectedMetadata({ uid: 10002 }),
      {
        platform: 'linux',
        effectiveUid: 10001,
      },
    ),
    true,
  );

  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-protected-file-'));
  try {
    const tokenFile = join(directory, 'broker-token');
    await writeFile(tokenFile, 'token-value\n', 'utf8');
    assert.equal(
      await readProtectedFile(tokenFile, {
        name: 'Broker bearer token',
        maxBytes: 64,
        allowTrailingNewline: true,
        platform: 'win32',
      }),
      'token-value',
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('management password loader accepts exactly one base64url line and rejects hidden newline tricks', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'st-gateway-management-password-'));
  const passwordFile = join(directory, 'management-password');
  try {
    await writeFile(passwordFile, `${'A'.repeat(43)}\n`, 'utf8');
    assert.equal(
      await loadManagementPasswordFile(passwordFile, { platform: 'win32' }),
      'A'.repeat(43),
    );

    for (const invalid of [
      `${'B'.repeat(43)}\r\n`,
      `${'C'.repeat(43)}\n\n`,
      `${'D'.repeat(31)}\n`,
      `${'E'.repeat(43)} secret\n`,
    ]) {
      await writeFile(passwordFile, invalid, 'utf8');
      await assert.rejects(
        () => loadManagementPasswordFile(passwordFile, { platform: 'win32' }),
        (error) => error.code === 'INVALID_MANAGEMENT_PASSWORD'
          || error.code === 'UNSAFE_PROTECTED_FILE',
      );
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('management argument escaping is exact and rejects control bytes', () => {
  assert.equal(quoteManagementArgument('reason "quoted" \\ path'), '"reason \\"quoted\\" \\\\ path"');
  assert.throws(() => quoteManagementArgument('bad\ncommand'), /forbidden/u);
});

test('management client connects with a Unix path only and emits exact authorization directives', async () => {
  class FakeSocket extends EventEmitter {
    constructor() {
      super();
      this.destroyed = false;
      this.writes = [];
      queueMicrotask(() => this.emit('connect'));
    }

    write(payload, _encoding, callback) {
      this.writes.push(payload);
      callback();
      queueMicrotask(() => this.emit('data', Buffer.from('SUCCESS: ok\n')));
      return true;
    }

    destroy() {
      this.destroyed = true;
    }
  }
  let connectionOptions;
  let socket;
  const client = new OpenVpnManagementClient({
    config: testConfig({ legacyManagement: true }).management,
    password: `${'A'.repeat(43)}\n`,
    onEvent: assert.fail,
    onFatal: assert.fail,
  });
  await client.connect({
    verifySocket: async () => {},
    createConnection: (options) => {
      connectionOptions = options;
      socket = new FakeSocket();
      return socket;
    },
  });
  await client.authorize(7, 2, '10.64.1.9', '255.255.255.0');
  await client.deny(8, 3, 'authorization_failed');
  await client.kill(9);
  assert.deepEqual(connectionOptions, { path: '/run/openvpn/gateway.sock' });
  assert.equal(socket.writes[0], `${'A'.repeat(43)}\n`);
  assert.equal(socket.writes[1], 'version 5\n');
  assert.equal(socket.writes[2], 'client-auth 7 2\nifconfig-push 10.64.1.9 255.255.255.0\nEND\n');
  assert.equal(socket.writes[3], 'client-deny 8 3 "authorization_failed"\n');
  assert.equal(socket.writes[4], 'client-kill 9\n');
});

test('management command rejection is fail-closed without reflecting OpenVPN text', async () => {
  class RejectingSocket extends EventEmitter {
    constructor() {
      super();
      this.destroyed = false;
      this.count = 0;
      queueMicrotask(() => this.emit('connect'));
    }

    write(_payload, _encoding, callback) {
      this.count += 1;
      callback();
      const response = this.count <= 2
        ? 'SUCCESS: ok\n'
        : 'ERROR: rejected secret.jwt.material\n';
      queueMicrotask(() => this.emit('data', Buffer.from(response)));
      return true;
    }

    destroy() {
      this.destroyed = true;
    }
  }
  const client = new OpenVpnManagementClient({
    config: testConfig({ legacyManagement: true }).management,
    password: 'B'.repeat(43),
    onEvent: assert.fail,
    onFatal: assert.fail,
  });
  await client.connect({
    verifySocket: async () => {},
    createConnection: () => new RejectingSocket(),
  });
  await assert.rejects(
    () => client.authorize(7, 2, '10.64.1.9', '255.255.255.0'),
    (error) => error.code === 'MANAGEMENT_COMMAND_REJECTED'
      && !error.message.includes('secret.jwt.material'),
  );
});

test('management command rejection does not poison later kill commands', async () => {
  class RecoveringSocket extends EventEmitter {
    constructor() {
      super();
      this.destroyed = false;
      this.writes = [];
      queueMicrotask(() => this.emit('connect'));
    }

    write(payload, _encoding, callback) {
      this.writes.push(payload);
      callback();
      const response = this.writes.length === 3
        ? 'ERROR: rejected secret.jwt.material\n'
        : 'SUCCESS: ok\n';
      queueMicrotask(() => this.emit('data', Buffer.from(response)));
      return true;
    }

    destroy() {
      this.destroyed = true;
    }
  }

  let socket;
  const client = new OpenVpnManagementClient({
    config: testConfig({ legacyManagement: true }).management,
    password: 'C'.repeat(43),
    onEvent: assert.fail,
    onFatal: assert.fail,
  });
  await client.connect({
    verifySocket: async () => {},
    createConnection: () => {
      socket = new RecoveringSocket();
      return socket;
    },
  });

  await assert.rejects(
    () => client.authorize(7, 2, '10.64.1.9', '255.255.255.0'),
    (error) => error.code === 'MANAGEMENT_COMMAND_REJECTED',
  );
  await client.kill(7);

  assert.equal(socket.writes[2], 'client-auth 7 2\nifconfig-push 10.64.1.9 255.255.255.0\nEND\n');
  assert.equal(socket.writes[3], 'client-kill 7\n');
});
