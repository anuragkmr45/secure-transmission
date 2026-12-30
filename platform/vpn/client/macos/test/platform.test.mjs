import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { MacOSPlatform, compileMacOSRules, rootAnchorIsFirst, validateMacOSPlan } from '../src/platform.mjs';
import { certificateFixture } from './certificate-fixture.mjs';

const now = Date.parse('2026-10-24T00:00:00.000Z');
function plan() {
  return {
    schemaVersion: 1, deviceId: '12345678-1234-4234-8234-123456789abc',
    gateway: { id: 'gateway-a', address: '192.0.2.10', port: 500, remoteIdentity: 'gateway.example.test' },
    credential: { ikeIdentity: `st-${'a'.repeat(32)}-${'a'.repeat(26)}`, certificateThumbprintSha256: 'a'.repeat(64), identityReference: 'YWJj', attested: false },
    applications: [{ id: '12345678-1234-4234-8234-123456789abd', address: '10.81.0.10', protocol: 'tcp', port: 443 }],
    controlEndpoints: [{ address: '192.0.2.20', port: 443 }, { address: '192.0.2.53', port: 53 }],
    dns: { servers: ['10.80.0.53'], domains: ['example.test'] }, tunnelInterface: 'utun7',
    profile: 'classical-ikev2', acceptanceMode: true,
    expiresAt: '2026-10-24T00:00:30.000Z', policySha256: 'b'.repeat(64),
  };
}

test('bootstrap PF rules allow only commissioned control/gateway traffic and block both families', () => {
  const bootstrap = plan();
  bootstrap.applications = [];
  bootstrap.credential = {};
  const rules = compileMacOSRules(bootstrap, { now });
  assert.match(rules, /192\.0\.2\.10 port \{ 500, 4500 \}/u);
  assert.match(rules, /proto \{ tcp, udp \} from any to 192\.0\.2\.53 port 53/u);
  assert.match(rules, /block drop out quick all\n$/u);
  assert.doesNotMatch(rules, /utun7|10\.81\.0\.10|10\.80\.0\.53/u);
});

test('connected PF rules bind app and DNS exceptions to one exact utun interface', () => {
  const rules = compileMacOSRules(plan(), { now, connected: true });
  assert.match(rules, /pass out quick on utun7 inet proto tcp from any to 10\.81\.0\.10 port 443/u);
  assert.match(rules, /pass out quick on utun7 inet proto \{ tcp, udp \} from any to 10\.80\.0\.53 port 53/u);
  assert.doesNotMatch(rules, /pass out quick all/u);
  assert.doesNotMatch(rules, /to 192\.0\.2\.53 port 53/u);
});

for (const [label, mutate] of [
  ['gateway injection', (p) => { p.gateway.address = '192.0.2.10\npass out all'; }],
  ['interface injection', (p) => { p.tunnelInterface = 'utun7;pass out all'; }],
  ['hostname instead of pinned IP', (p) => { p.gateway.address = 'gateway.example.test'; }],
  ['expired grant', (p) => { p.expiresAt = '2026-10-23T00:00:00Z'; }],
  ['invalid application port', (p) => { p.applications[0].port = 65536; }],
  ['unattested production key', (p) => { p.acceptanceMode = false; }],
  ['unproven hybrid profile', (p) => { p.profile = 'hybrid-pqc'; }],
  ['control/application route overlap', (p) => { p.applications[0].address = p.controlEndpoints[0].address; }],
]) {
  test(`macOS plan rejects ${label} before native commands`, () => {
    const value = plan(); mutate(value);
    assert.throws(() => validateMacOSPlan(value, now));
  });
}

test('only a first quick parent anchor can establish containment precedence', () => {
  assert.equal(rootAnchorIsFirst('anchor "secure-transmission" quick all\nanchor "com.apple/*" all\n'), true);
  assert.equal(rootAnchorIsFirst('pass out quick all\nanchor "secure-transmission" quick all\n'), false);
  assert.equal(rootAnchorIsFirst('anchor "secure-transmission" all\n'), false);
  assert.equal(rootAnchorIsFirst('anchor "com.apple/*" all\nanchor "secure-transmission" quick all\n'), false);
});

async function fixture(callback) {
  const stateDirectory = await mkdtemp(join(tmpdir(), 'st-macos-adapter-'));
  const state = { rules: '', connected: false, peer: '192.0.2.10', routeInterface: 'utun7', dnsInterface: 'utun7', calls: [] };
  const configured = plan();
  const run = async (executable, args, options = {}) => {
    state.calls.push({ executable, args, input: options.input });
    let stdout = '';
    if (executable === '/native/helper') {
      const request = JSON.parse(options.input);
      if (request.operation === 'start-vpn') state.connected = true;
      if (request.operation === 'stop-vpn') state.connected = false;
      const result = request.operation === 'http' ? { status: 200, headers: {}, body: { ok: true } }
        : request.operation === 'install-certificate' ? { identityReference: 'YWJj',
          certificateThumbprintSha256: request.payload.certificateThumbprintSha256,
          certificateChainPem: `${request.payload.certificate_pem}\n${request.payload.chain_pem}` }
        : { connected: state.connected, status: state.connected ? 'connected' : 'disconnected',
          gatewayAddress: state.peer, ikeIdentity: configured.credential.ikeIdentity };
      stdout = JSON.stringify({ ok: true, result });
    } else if (executable === '/sbin/pfctl') {
      if (args[0] === '-sr') stdout = 'anchor "secure-transmission" quick all\n';
      if (args[0] === '-s') stdout = 'Status: Enabled\n';
      if (args[0] === '-a' && args.includes('-f') && !args.includes('-n')) state.rules = options.input;
      if (args[0] === '-a' && args.includes('-sr')) stdout = state.rules;
    } else if (executable === '/sbin/route') stdout = `interface: ${args.at(-1).startsWith('10.') ? state.routeInterface : 'en0'}\n`;
    else if (executable === '/usr/sbin/scutil') stdout = `resolver #1\n  nameserver[0] : 10.80.0.53\n  if_index : 8 (${state.dnsInterface})\n`;
    return { stdout, stderr: '' };
  };
  const adapter = new MacOSPlatform({ helperPath: '/native/helper', stateDirectory, run,
    caPath: join(stateDirectory, 'ca.pem'), allowedOrigins: ['https://broker.example.test'],
    acceptanceMode: true, clock: () => now, sleep: async () => {} });
  // This fixture substitutes only the OS-specific signed-file verification;
  // production helpers always verify root ownership and codesign before exec.
  adapter.verifyHelperExecutable = async () => {};
  try { await callback({ adapter, state, plan: configured, stateDirectory }); }
  finally { await rm(stateDirectory, { recursive: true, force: true }); }
}

test('macOS adapter enforces PF before native VPN and checks exact peer, route and DNS', async () => fixture(async ({ adapter, state, plan }) => {
  await adapter.protect(plan);
  const result = await adapter.connect(plan);
  assert.equal(result.connected, true);
  assert.equal(result.protectedDns, true);
  const pfApply = state.calls.findIndex((call) => call.executable === '/sbin/pfctl' && call.args.includes('-f') && !call.args.includes('-n'));
  const vpnStart = state.calls.findIndex((call) => call.input?.includes('"operation":"start-vpn"'));
  assert.ok(pfApply >= 0 && pfApply < vpnStart);
}));

test('route mismatch stops native VPN and removes application permits', async () => fixture(async ({ adapter, state, plan }) => {
  await adapter.protect(plan);
  state.routeInterface = 'en0';
  await assert.rejects(adapter.connect(plan), /route is not bound/u);
  assert.equal(state.connected, false);
  assert.doesNotMatch(state.rules, /10\.81\.0\.10/u);
  assert.ok(state.calls.some((call) => call.args[0] === '-F' && call.args[1] === 'states'));
}));

test('native IKE negotiation leaves applications blocked until broker admission is accepted', async () => fixture(async ({ adapter, state, plan }) => {
  plan.deferApplicationAccess = true;
  await adapter.protect(plan);
  const negotiated = await adapter.connect(plan);
  assert.equal(negotiated.connected, true);
  assert.equal(negotiated.applicationsBlocked, true);
  assert.doesNotMatch(state.rules, /10\.81\.0\.10|10\.80\.0\.53/u);
  plan.deferApplicationAccess = false;
  const active = await adapter.refresh(plan);
  assert.equal(active.connected, true);
  assert.equal(active.applicationsBlocked, false);
  assert.match(state.rules, /10\.81\.0\.10/u);
}));

test('automatic utun discovery remains closed until gateway proof and pins the observed interface', async () => fixture(async ({ adapter, state, plan }) => {
  plan.tunnelInterface = 'auto';
  plan.deferApplicationAccess = true;
  await adapter.protect(plan);
  const result = await adapter.connect(plan);
  assert.equal(result.tunnelInterface, 'utun7');
  assert.equal(result.applicationsBlocked, true);
  assert.doesNotMatch(state.rules, /on utun7/u);
  const resolved = { ...plan, tunnelInterface: result.tunnelInterface, deferApplicationAccess: false };
  await adapter.refresh(resolved);
  assert.match(state.rules, /on utun7/u);
  state.routeInterface = 'utun8';
  assert.equal((await adapter.status(resolved)).connected, false);
  await assert.rejects(adapter.refresh(resolved), /drifted/u);
  assert.equal(state.connected, false);
  await adapter.protect(plan);
  assert.equal((await adapter.connect(plan)).tunnelInterface, 'utun8');
  assert.doesNotMatch(state.rules, /on utun[78]/u);
}));

test('DNS on a physical interface is never reported as protected DNS', async () => fixture(async ({ adapter, state, plan }) => {
  await adapter.protect(plan);
  await adapter.connect(plan);
  state.dnsInterface = 'en0';
  assert.equal((await adapter.status(plan)).connected, false);
  await assert.rejects(adapter.refresh(plan), /drifted/u);
  assert.equal(state.connected, false);
  assert.doesNotMatch(state.rules, /10\.81\.0\.10/u);
}));

test('PF drift and peer mismatch withdraw readiness instead of trusting a connected OS status', async () => fixture(async ({ adapter, state, plan }) => {
  await adapter.protect(plan); await adapter.connect(plan);
  state.rules += 'pass out quick all\n';
  assert.equal((await adapter.status(plan)).enforced, false);
  await adapter.protect(plan); await adapter.connect(plan);
  state.peer = '192.0.2.11';
  assert.equal((await adapter.status(plan)).connected, false);
}));

test('expired disconnect still installs deny-all and flushes retained PF states', async () => fixture(async ({ adapter, state, plan }) => {
  await adapter.protect(plan); await adapter.connect(plan);
  plan.expiresAt = '2026-01-01T00:00:00.000Z';
  const result = await adapter.disconnect(plan);
  assert.equal(result.enforced, true);
  assert.equal(state.connected, false);
  assert.equal(state.rules, 'pass out quick on lo0 all\nblock drop out quick all\n');
}));

test('lease expiry during PF application stops IKE and clears granted state', async () => fixture(async ({ adapter, state, plan }) => {
  await adapter.protect(plan);
  const run = adapter.run;
  adapter.run = async (executable, args, options) => {
    const result = await run(executable, args, options);
    if (executable === '/sbin/pfctl' && args.includes('-f') && !args.includes('-n') && options?.input?.includes('on utun7')) {
      adapter.clock = () => now + 60_000;
    }
    return result;
  };
  await assert.rejects(adapter.connect(plan), /lease expired/u);
  assert.equal(state.connected, false);
  assert.equal(state.rules, 'pass out quick on lo0 all\nblock drop out quick all\n');
}));

test('a longer retained connecting plan cannot extend the persisted native permit lease', async () => fixture(async ({ adapter, state, plan }) => {
  plan.expiresAt = new Date(now + 90000).toISOString();
  plan.deferApplicationAccess = true;
  await adapter.protect(plan); await adapter.connect(plan);
  const activated = { ...plan, deferApplicationAccess: false, expiresAt: new Date(now + 10000).toISOString() };
  await adapter.refresh(activated);
  // Simulate a crash after permit activation but before the shorter connected
  // plan is published; a restarted watchdog retains the older caller plan.
  adapter.applied = null;
  adapter.clock = () => now + 11000;
  const observed = await adapter.status(plan);
  assert.equal(observed.connected, false);
  assert.equal(observed.enforced, false);
  assert.equal(observed.protectedDns, false);
  await assert.rejects(adapter.refresh(plan), /drifted/u);
  assert.equal(state.connected, false);
  assert.equal(state.rules, 'pass out quick on lo0 all\nblock drop out quick all\n');
}));

test('invalid persisted lease metadata is rejected rather than inferred from a valid caller plan', async () => fixture(async ({ adapter, plan, stateDirectory }) => {
  await adapter.protect(plan); await adapter.connect(plan);
  const path = join(stateDirectory, 'enforcement.json');
  const saved = JSON.parse(await readFile(path, 'utf8'));
  for (const expiresAt of [undefined, null, 0, 'not-a-timestamp']) {
    await writeFile(path, JSON.stringify({ ...saved, expiresAt }));
    adapter.applied = null;
    await assert.rejects(adapter.status(plan), /Persisted macOS enforcement state is invalid/u);
  }
}));

test('installed lease expiring during native status readback cannot report readiness', async () => fixture(async ({ adapter, plan }) => {
  plan.expiresAt = new Date(now + 90000).toISOString();
  await adapter.protect(plan); await adapter.connect(plan);
  await adapter.refresh({ ...plan, expiresAt: new Date(now + 10000).toISOString() });
  const run = adapter.run;
  adapter.run = async (executable, args, options) => {
    const result = await run(executable, args, options);
    if (executable === '/sbin/route') adapter.clock = () => now + 11000;
    return result;
  };
  const observed = await adapter.status(plan);
  assert.equal(observed.connected, false);
  assert.equal(observed.enforced, false);
  assert.equal(observed.protectedDns, false);
}));

test('native helper exposes only bounded stable failure codes', async () => fixture(async ({ adapter }) => {
  adapter.run = async () => {
    const error = new Error('command failed');
    error.stdout = JSON.stringify({ ok: false, error: 'macos_user_hardware_key_agent_not_commissioned' });
    throw error;
  };
  await assert.rejects(adapter.createEnrollment({ deviceId: plan().deviceId, deviceDnsName: 'mac.example.test', acceptanceMode: false }),
    /macos_user_hardware_key_agent_not_commissioned/u);
}));

test('disconnect still stops IKE if PF closure cannot be applied', async () => fixture(async ({ adapter, state, plan }) => {
  await adapter.protect(plan); await adapter.connect(plan);
  const run = adapter.run;
  adapter.run = async (executable, args, options) => {
    if (executable === '/sbin/pfctl' && args[0] === '-sr') return { stdout: 'pass out quick all\n', stderr: '' };
    return run(executable, args, options);
  };
  await assert.rejects(adapter.disconnect(plan), /first root PF rule/u);
  assert.equal(state.connected, false);
}));

test('HTTPS transport rejects arbitrary origins before invoking the identity helper', async () => fixture(async ({ adapter, state, stateDirectory }) => {
  await writeFile(join(stateDirectory, 'ca.pem'), 'commissioned-public-ca');
  await assert.rejects(adapter.request({ url: 'https://attacker.example.test/api', method: 'POST' }), /not commissioned/u);
  assert.equal(state.calls.length, 0);
  const result = await adapter.request({ url: 'https://broker.example.test/api/v1/auth/me', clientCertificate: false });
  assert.equal(result.status, 200);
  const request = JSON.parse(state.calls[0].input);
  assert.equal(request.payload.caCertificatePem, 'commissioned-public-ca');
  assert.equal(request.payload.clientCertificate, false);
}));

test('macOS transport preserves OIDC form bodies and avoids implicit device identity on IdP requests', async () => fixture(async ({ adapter, state, stateDirectory }) => {
  await writeFile(join(stateDirectory, 'ca.pem'), 'commissioned-public-ca');
  await adapter.request({ url: 'https://broker.example.test/token', method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'grant_type=authorization_code&code=opaque' });
  const payload = JSON.parse(state.calls[0].input).payload;
  assert.equal(payload.body, 'grant_type=authorization_code&code=opaque');
  assert.equal(payload.headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(payload.clientCertificate, false);
  assert.equal(payload.timeoutMs, 5000);
}));

test('certificate installation joins the validated public chain without private-key conversion', async () => fixture(async ({ adapter, state }) => {
  const certificates = certificateFixture(now);
  await adapter.installCertificate({ certificate_pem: certificates.leaf, chain_pem: [certificates.intermediate, certificates.root],
    ikeIdentity: plan().credential.ikeIdentity, certificateThumbprintSha256: certificates.thumbprint(certificates.leaf) }, 'YWJj');
  const payload = JSON.parse(state.calls[0].input).payload;
  assert.equal(payload.chain_pem, `${certificates.intermediate}\n${certificates.root}`);
  assert.equal(payload.keyReference, 'YWJj');
  assert.equal(payload.privateKey, undefined);
}));

test('restarted mTLS transport sends exact persisted intermediate chain while ordinary HTTPS sends none', async () => fixture(async ({ adapter, state, stateDirectory }) => {
  const certificates = certificateFixture(now);
  await writeFile(join(stateDirectory, 'ca.pem'), 'separate-site-TLS-anchor');
  adapter.identityReference = 'YWJj';
  adapter.credential = { certificateChainPem: `${certificates.leaf}\n${certificates.intermediate}\n${certificates.root}`,
    certificateThumbprintSha256: certificates.thumbprint(certificates.leaf) };
  await adapter.request({ url: 'https://broker.example.test/api/v1/auth/me', clientCertificate: true });
  const mtls = JSON.parse(state.calls.at(-1).input).payload;
  assert.match(mtls.certificateChainPem, /BEGIN CERTIFICATE/u);
  assert.equal(mtls.certificateChainPem.match(/BEGIN CERTIFICATE/gu).length, 3);
  assert.equal(mtls.caCertificatePem, 'separate-site-TLS-anchor');
  await adapter.request({ url: 'https://broker.example.test/token' });
  assert.equal(JSON.parse(state.calls.at(-1).input).payload.certificateChainPem, null);
}));

test('direct-root identity retains the root for validation but mTLS chain remains bounded', async () => fixture(async ({ adapter, state, stateDirectory }) => {
  const certificates = certificateFixture(now);
  await writeFile(join(stateDirectory, 'ca.pem'), 'separate-site-TLS-anchor');
  const installed = await adapter.installCertificate({ certificate_pem: certificates.direct, chain_pem: [certificates.root],
    certificateThumbprintSha256: certificates.thumbprint(certificates.direct) }, 'YWJj');
  adapter.credential = installed;
  await adapter.request({ url: 'https://broker.example.test/api/v1/auth/me', clientCertificate: true });
  assert.equal(JSON.parse(state.calls.at(-1).input).payload.certificateChainPem.match(/BEGIN CERTIFICATE/gu).length, 2);
}));

test('mTLS rejects omitted/reordered/duplicate/foreign/expired issuer paths before helper execution', async () => fixture(async ({ adapter, state, stateDirectory }) => {
  const certificates = certificateFixture(now);
  await writeFile(join(stateDirectory, 'ca.pem'), 'separate-site-TLS-anchor');
  const valid = `${certificates.leaf}\n${certificates.intermediate}\n${certificates.root}`;
  for (const chain of [undefined, certificates.leaf, `${certificates.leaf}\n${certificates.root}`,
    `${certificates.leaf}\n${certificates.substitutedIntermediate}\n${certificates.root}`,
    `${certificates.leaf}\n${certificates.root}\n${certificates.intermediate}`,
    `${certificates.leaf}\n${certificates.intermediate}\n${certificates.intermediate}\n${certificates.root}`,
    `${certificates.otherLeaf}\n${certificates.intermediate}\n${certificates.root}`, `${valid}\nforeign bytes`, ' '.repeat(294913)]) {
    adapter.credential = { certificateChainPem: chain, certificateThumbprintSha256: certificates.thumbprint(certificates.leaf) };
    await assert.rejects(adapter.request({ url: 'https://broker.example.test/api', clientCertificate: true }));
  }
  adapter.credential = { certificateChainPem: valid, certificateThumbprintSha256: certificates.thumbprint(certificates.leaf) };
  adapter.clock = () => now + 3600000;
  await assert.rejects(adapter.request({ url: 'https://broker.example.test/api', clientCertificate: true }), /not current/u);
  assert.equal(state.calls.length, 0);
}));

test('local installation retry retains the exact issued path and rejects substituted native readback', async () => fixture(async ({ adapter, state }) => {
  const certificates = certificateFixture(now);
  const issued = { certificate_pem: certificates.leaf, chain_pem: [certificates.intermediate, certificates.root],
    certificateThumbprintSha256: certificates.thumbprint(certificates.leaf) };
  const run = adapter.run;
  let interrupted = true;
  adapter.run = async (...args) => {
    const result = await run(...args);
    if (interrupted) { interrupted = false; throw new Error('simulated interruption after native public-certificate additions'); }
    return result;
  };
  await assert.rejects(adapter.installCertificate(issued, 'YWJj'), /simulated interruption/u);
  const installed = await adapter.installCertificate(issued, 'YWJj');
  assert.equal(installed.certificateChainPem, `${certificates.leaf}\n${certificates.intermediate}\n${certificates.root}`);
  assert.deepEqual(JSON.parse(state.calls[0].input).payload, JSON.parse(state.calls[1].input).payload);
  adapter.run = async (...args) => {
    const result = await run(...args);
    const response = JSON.parse(result.stdout);
    response.result.certificateChainPem = `${certificates.otherLeaf}\n${certificates.intermediate}\n${certificates.root}`;
    return { ...result, stdout: JSON.stringify(response) };
  };
  await assert.rejects(adapter.installCertificate(issued, 'YWJj'), /enrolled leaf/u);
}));

test('an untrusted native helper is rejected before any enrollment or HTTPS execution', async () => fixture(async ({ adapter, state, stateDirectory }) => {
  adapter.verifyHelperExecutable = async () => { throw new Error('publisher verification failed'); };
  await writeFile(join(stateDirectory, 'ca.pem'), 'commissioned-public-ca');
  await assert.rejects(adapter.createEnrollment({ deviceId: plan().deviceId, deviceDnsName: 'mac.example.test', acceptanceMode: true }), /publisher verification failed/u);
  await assert.rejects(adapter.request({ url: 'https://broker.example.test/jwks' }), /publisher verification failed/u);
  assert.equal(state.calls.length, 0);
}));

test('native HTTPS timeout retains the portable failover error code without server content', async () => fixture(async ({ adapter, stateDirectory }) => {
  await writeFile(join(stateDirectory, 'ca.pem'), 'commissioned-public-ca');
  adapter.run = async () => {
    const error = new Error('native exit');
    error.stdout = JSON.stringify({ ok: false, error: 'http_request_timeout' });
    throw error;
  };
  await assert.rejects(adapter.request({ url: 'https://broker.example.test/token' }), (error) => error.code === 'HTTP_TIMEOUT');
}));

test('disconnect waits for OS completion before a fresh IKE configuration can be used', async () => fixture(async ({ adapter, state, plan }) => {
  await adapter.protect(plan); await adapter.connect(plan);
  const run = adapter.run;
  let polls = 0;
  adapter.run = async (executable, args, options) => {
    if (executable === '/native/helper') {
      const operation = JSON.parse(options.input).operation;
      if (operation === 'stop-vpn') return { stdout: JSON.stringify({ ok: true, result: { status: 'disconnecting', connected: false } }) };
      if (operation === 'vpn-status' && polls++ === 0) return { stdout: JSON.stringify({ ok: true, result: { status: 'disconnecting', connected: false } }) };
      if (operation === 'vpn-status') { state.connected = false; return { stdout: JSON.stringify({ ok: true, result: { status: 'disconnected', connected: false } }) }; }
    }
    return run(executable, args, options);
  };
  await adapter.disconnect(plan);
  assert.equal(polls, 2);
  assert.equal(state.connected, false);
}));
