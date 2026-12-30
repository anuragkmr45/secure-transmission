import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { compileNftables, compileSwanctl, firewallReadbackDigest, LinuxPlatform, parseRawSas, validateLinuxPlan, verifyDedicatedVici, verifySa } from '../src/platform.mjs';

const NOW = Date.parse('2026-10-24T10:00:00Z');
test('protected application and DNS addresses cannot bypass through a control or gateway exception', () => {
  assert.throws(() => validateLinuxPlan(sample({ controlEndpoints: [{ address: '10.80.0.2', port: 443 }] }), NOW), { code: 'LINUX_ROUTE_SCOPE_CONFLICT' });
  assert.throws(() => validateLinuxPlan(sample({ controlEndpoints: [{ address: '10.80.0.53', port: 443 }] }), NOW), { code: 'LINUX_ROUTE_SCOPE_CONFLICT' });
  assert.throws(() => validateLinuxPlan(sample({ gateway: { id: 'gateway-01', address: '10.80.0.2', port: 500, remoteIdentity: 'gateway.example.test' } }), NOW), { code: 'LINUX_ROUTE_SCOPE_CONFLICT' });
});
function sample(overrides = {}) {
  return {
    schemaVersion: 1, deviceId: '00000000-0000-4000-8000-000000000001',
    gateway: { id: 'gateway-01', address: '192.0.2.1', port: 500, remoteIdentity: 'gateway.example.test' },
    credential: { certificatePath: '/secure/certificate.pem', privateKeyPath: '/secure/private.pem', caPath: '/secure/issuer.pem', ikeIdentity: `st-${'0'.repeat(32)}-${'a'.repeat(26)}`, certificateThumbprintSha256: 'a'.repeat(64), attested: false },
    applications: [{ id: '00000000-0000-4000-8000-000000000002', address: '10.80.0.2', protocol: 'tcp', port: 443 }],
    controlEndpoints: [{ address: '192.0.2.2', port: 443 }], dns: { servers: ['10.80.0.53'], domains: ['example.test'] },
    tunnelInterface: 'stxfrm0', profile: 'classical-ikev2', acceptanceMode: true, expiresAt: '2026-10-24T10:01:00Z', policySha256: 'b'.repeat(64), userUid: 1000, resolverUid: 193, ...overrides,
  };
}
function raw(plan = sample(), changes = '') {
  return `list-sa event {secure-transmission-client {uniqueid=1 version=2 state=ESTABLISHED local-id=${plan.credential.ikeIdentity} remote-id=${plan.gateway.remoteIdentity} remote-host=${plan.gateway.address} encr-alg=AES_CBC encr-keysize=256 prf-alg=PRF_HMAC_SHA2_384 dh-group=ECP_384 ${changes}child-sas {secure-transmission-app-1 {name=secure-transmission-app state=INSTALLED protocol=ESP encr-alg=AES_GCM_16 encr-keysize=256 local-ts=[10.82.0.1/32] remote-ts=[10.80.0.2/32]}}}}\n`;
}

test('Linux plans explicitly gate unsupported production and PQ claims', () => {
  assert.equal(validateLinuxPlan(sample(), NOW).xfrmInterfaceId, 4242);
  assert.throws(() => validateLinuxPlan(sample({ acceptanceMode: false }), NOW), /production hardware-key attestation/u);
  assert.throws(() => validateLinuxPlan(sample({ profile: 'hybrid-pqc' }), NOW), /classical IKEv2/u);
  const plan = sample(); plan.credential.attested = true;
  assert.throws(() => validateLinuxPlan(plan, NOW), /cannot claim hardware attestation/u);
});

test('native plans reject shell/config injection and unsafe tuple input', () => {
  for (const override of [
    { tunnelInterface: 'stxfrm0;reboot' },
    { gateway: { ...sample().gateway, remoteIdentity: 'gateway\ninclude /tmp/a' } },
    { credential: { ...sample().credential, privateKeyPath: '/secure/../etc/passwd' } },
    { applications: [{ ...sample().applications[0], address: '0.0.0.0/0' }] },
    { userUid: 0 }, { resolverUid: -1 }, { xfrmInterfaceId: 0 },
  ]) assert.throws(() => validateLinuxPlan(sample(override), NOW));
});

test('bootstrap protection needs no certificate but requires explicit local user and resolver UIDs', () => {
  const plan = sample(); delete plan.credential; delete plan.expiresAt; delete plan.policySha256;
  assert.deepEqual(validateLinuxPlan(plan, NOW, { bootstrap: true }).credential, {});
  delete plan.userUid;
  assert.throws(() => validateLinuxPlan(plan, NOW, { bootstrap: true }), /numeric UIDs/u);
});

test('bootstrap resolver permits are exact and withdrawn once protected DNS is active', () => {
  const plan = validateLinuxPlan(sample({ bootstrapDnsServers: ['192.0.2.53'] }), NOW);
  assert.match(compileNftables(plan, { connected: false, now: NOW }), /ip daddr 192\.0\.2\.53 udp dport 53 accept/u);
  assert.doesNotMatch(compileNftables(plan, { connected: true, now: NOW }), /ip daddr 192\.0\.2\.53/u);
});

test('leases reject expiry, invalid clocks and unbounded authorization', () => {
  assert.throws(() => validateLinuxPlan(sample(), NOW + 60000), /lease/u);
  assert.throws(() => validateLinuxPlan(sample(), NaN), /lease/u);
  assert.throws(() => validateLinuxPlan(sample({ expiresAt: '2026-10-25T10:00:00Z' }), NOW), /lease/u);
});

test('nftables grants expire inside the kernel and every application packet matches a live tuple', () => {
  const plan = validateLinuxPlan(sample(), NOW);
  const rules = compileNftables(plan, { connected: true, existing: true, now: NOW });
  assert.match(rules, /delete table inet secure_transmission_client/u);
  assert.match(rules, /10\.80\.0\.2 \. 443 timeout 60000ms/u);
  assert.match(rules, /10\.80\.0\.53 timeout 60000ms/u);
  assert.match(rules, /oifname "stxfrm0" meta skuid 1000 ip daddr \. tcp dport @app_tcp accept/u);
  assert.match(rules, /meta nfproto ipv6 drop/u);
  assert.equal((rules.match(/policy drop/gu) ?? []).length, 3);
  assert.doesNotMatch(rules, /flush ruleset|ct state established,related accept/u);
  assert.throws(() => compileNftables(plan, { connected: true, now: NOW + 60000 }), /expired/u);
});

test('disconnected protection contains no application or protected DNS permits', () => {
  const rules = compileNftables(validateLinuxPlan(sample(), NOW), { connected: false, now: NOW });
  assert.doesNotMatch(rules, /elements =/u);
  assert.match(rules, /ip daddr 192\.0\.2\.2 tcp dport 443 accept/u);
  assert.doesNotMatch(rules, /ip daddr 10\.80\.0\.53 udp dport 53 accept/u);
});

test('strongSwan config binds exact generation identity, certificate and selectors', () => {
  const source = compileSwanctl(validateLinuxPlan(sample(), NOW));
  assert.match(source, /aes256-sha384-prfsha384-ecp384/u);
  assert.match(source, /aes256gcm16-ecp384/u);
  assert.match(source, /remote_ts = 10\.80\.0\.2\/32\[tcp\/443\]/u);
  assert.match(source, /if_id_out = 4242/u);
  assert.match(source, /revocation = strict/u);
  assert.doesNotMatch(source, /remote_ts = 0\.0\.0\.0\/0/u);
});

test('VICI raw status requires exact peer, identity and observed crypto', () => {
  const plan = validateLinuxPlan(sample(), NOW); const sa = parseRawSas(raw());
  assert.equal(verifySa(sa, plan), true);
  assert.deepEqual(sa['child-sas']['secure-transmission-app-1']['local-ts'], ['10.82.0.1/32']);
  for (const [field, value] of [['remote-id', 'other.test'], ['remote-host', '192.0.2.3'], ['encr-keysize', '128'], ['dh-group', 'MODP_2048']]) {
    assert.throws(() => verifySa({ ...sa, [field]: value }, plan));
  }
  assert.equal(verifySa(null, plan), false);
  assert.throws(() => parseRawSas(raw() + raw()), /More than one/u);
  assert.throws(() => parseRawSas(raw(sample(), 'version=1 ')), /Duplicate/u);
});

test('VICI loaders refuse another VPN connection or SA instead of reconciling it away', () => {
  assert.doesNotThrow(() => verifyDedicatedVici('list-conns reply {}\n', 'list-conns'));
  assert.doesNotThrow(() => verifyDedicatedVici('list-conns event {secure-transmission-client {version=2}}\n', 'list-conns'));
  assert.throws(() => verifyDedicatedVici('list-conns event {other-vpn {version=2}}\n', 'list-conns'), { code: 'LINUX_VICI_NOT_DEDICATED' });
  assert.throws(() => verifyDedicatedVici('list-sa event {other-vpn {version=2}}\n', 'list-sa'), { code: 'LINUX_VICI_NOT_DEDICATED' });
});

function fixture({ failAt } = {}) {
  const calls = []; const writes = new Map();
  let nftExists = false;
  let interfaceExists = false;
  const routes = new Map();
  const nativeTable = JSON.stringify({ nftables: ['input', 'output', 'forward'].map((name) => ({ chain: { table: 'secure_transmission_client', name, policy: 'drop' } })) });
  const filesystem = {
    mkdir: async () => {},
    lstat: async () => ({ uid: 0, mode: 0o700, isSymbolicLink: () => false, isDirectory: () => true, isFile: () => true, isSocket: () => true }),
    writeFile: async (path, value) => { writes.set(path, value); },
    open: async () => ({ sync: async () => {}, close: async () => {} }),
    rename: async (from, to) => { writes.set(to, writes.get(from)); writes.delete(from); },
    readFile: async (path) => writes.get(path),
  };
  const run = async (command, args, options = {}) => {
    calls.push({ command, args, options });
    if (failAt && args.includes(failAt)) throw new Error('injected native failure');
    if (args.includes('list') && args.includes('table')) return { code: nftExists ? 0 : 1, stdout: nativeTable, stderr: '' };
    if (command.endsWith('/nft') && args[0] === '--file') nftExists = true;
    if (args.includes('show') && args.includes('route')) return { code: 0, stdout: JSON.stringify(routes.has(args.at(-1)) ? [routes.get(args.at(-1))] : []), stderr: '' };
    if (args.includes('show')) return { code: interfaceExists ? 0 : 1, stdout: JSON.stringify([{ linkinfo: { info_kind: 'xfrm', info_data: { if_id: 4242 } } }]), stderr: '' };
    if (args[0] === 'route' && ['add', 'replace'].includes(args[1])) routes.set(args[2], { dst: args[2], dev: args[args.indexOf('dev') + 1], prefsrc: args[args.indexOf('src') + 1], protocol: '186' });
    if (args.includes('add') && args.includes('xfrm')) interfaceExists = true;
    if (command.endsWith('/resolvectl') && args[0] === 'dns' && args.length === 2) return { code: 0, stdout: 'Link 3 (stxfrm0): 10.80.0.53\n', stderr: '' };
    if (args.includes('--list-sas')) return { code: 0, stdout: raw(), stderr: '' };
    return { code: 0, stdout: '', stderr: '' };
  };
  const adapter = new LinuxPlatform({ run, filesystem, clock: () => NOW, platform: 'linux', getuid: () => 0 });
  adapter.verifyCredential = async () => ({ certificatePem: 'fixture-leaf', keyPem: 'fixture-key', issuerPems: ['fixture-intermediate', 'fixture-root'] });
  return { adapter, calls, writes, routes };
}

test('connect installs deny before native IKE and opens timed tuples after peer verification', async () => {
  const { adapter, calls, writes } = fixture();
  const result = await adapter.connect(sample());
  assert.equal(result.connected, true);
  assert.equal(result.productionReady, false);
  const loader = calls.find((call) => call.args.includes('--load-creds'));
  const configPath = loader.args[loader.args.indexOf('--file') + 1];
  const directory = configPath.slice(0, -'/swanctl.conf'.length);
  assert.equal(writes.get(`${directory}/private/client.pem`), 'fixture-key');
  assert.equal(writes.get(`${directory}/x509/client.pem`), 'fixture-leaf');
  assert.equal(writes.get(`${directory}/x509ca/issuer-0.pem`), 'fixture-intermediate');
  assert.equal(writes.get(`${directory}/x509ca/issuer-1.pem`), 'fixture-root');
  assert.match(writes.get(configPath), /cacerts = .*\/x509ca\/issuer-1\.pem/u);
  const apply = calls.filter((call) => call.command.endsWith('/nft') && call.args[0] === '--file');
  assert.equal(apply.length, 2);
  assert.doesNotMatch(apply[0].options.stdin, /elements =/u);
  assert.match(apply[1].options.stdin, /timeout 59000ms/u);
  assert.equal(apply[1].options.timeoutMs, 1000);
  assert.ok(calls.findIndex((call) => call.args.includes('--initiate')) > calls.indexOf(apply[0]));
  assert.ok(calls.some((call) => call.args.join(' ') === 'route add 10.80.0.2/32 dev stxfrm0 src 10.82.0.1 proto 186'));
  assert.match(writes.get('/var/lib/secure-transmission/client/state.json'), /"phase":"connected"/u);
  for (const call of calls.filter((item) => item.command.endsWith('/swanctl'))) assert.ok(call.args.includes('unix:///run/charon/charon.vici'));
});

test('foreign VICI profile is preserved and application permissions stay denied', async () => {
  const { adapter, calls, writes } = fixture(); const originalRun = adapter.run;
  adapter.run = async (command, args, options) => {
    const result = await originalRun(command, args, options);
    return args.includes('--list-conns') ? { code: 0, stdout: 'list-conns event {corporate-vpn {version=2}}\n' } : result;
  };
  await assert.rejects(adapter.connect(sample()), { code: 'LINUX_VICI_NOT_DEDICATED' });
  assert.ok(calls.every((call) => !call.args.includes('--load-conns') && !call.args.includes('--load-creds') && !call.args.includes('--initiate')));
  assert.doesNotMatch(writes.get('/var/lib/secure-transmission/client/firewall.nft'), /elements =/u);
});

test('firewall readback ignores handles/remaining lifetime but detects changed rules', () => {
  const first = { nftables: [{ metainfo: { version: '1' } }, { rule: { handle: 1, expr: [{ accept: null }] } }, { element: { val: '10.0.0.1', expires: 1000 } }] };
  const second = structuredClone(first); second.nftables[1].rule.handle = 2; second.nftables[2].element.expires = 999;
  assert.equal(firewallReadbackDigest(JSON.stringify(first)), firewallReadbackDigest(JSON.stringify(second)));
  second.nftables[1].rule.expr = [{ drop: null }];
  assert.notEqual(firewallReadbackDigest(JSON.stringify(first)), firewallReadbackDigest(JSON.stringify(second)));
});

test('native connect failure restores deny and terminates the exact IKE connection', async () => {
  const { adapter, calls } = fixture({ failAt: '--initiate' });
  await assert.rejects(adapter.connect(sample()), /injected native failure/u);
  const apply = calls.filter((call) => call.command.endsWith('/nft') && call.args[0] === '--file');
  assert.equal(apply.length, 2);
  assert.doesNotMatch(apply.at(-1).options.stdin, /elements =/u);
  assert.ok(calls.some((call) => call.args.includes('--terminate') && call.args.includes('secure-transmission-client')));
});

test('expiry while checking native grants cannot install application permits', async () => {
  const { adapter, calls } = fixture();
  let now = NOW; adapter.clock = () => now;
  const original = adapter.run;
  adapter.run = async (command, args, options = {}) => {
    const result = await original(command, args, options);
    if (command.endsWith('/nft') && args[0] === '--check' && options.stdin?.includes('elements =')) now = NOW + 60000;
    return result;
  };
  await assert.rejects(adapter.connect(sample()), /expired/u);
  assert.ok(!calls.some((call) => call.command.endsWith('/nft') && call.args[0] === '--file' && call.options.stdin.includes('elements =')));
  assert.ok(calls.some((call) => call.args.includes('--terminate')));
});

test('IKE termination is attempted even when failed connect cannot reinstall nftables deny', async () => {
  const { adapter, calls } = fixture({ failAt: '--initiate' });
  const original = adapter.run; let applyCount = 0;
  adapter.run = async (command, args, options) => {
    if (command.endsWith('/nft') && args[0] === '--file' && ++applyCount > 1) throw new Error('injected firewall unavailable');
    return original(command, args, options);
  };
  await assert.rejects(adapter.connect(sample()), /firewall unavailable/u);
  assert.ok(calls.some((call) => call.args.includes('--terminate')));
});

test('refresh extends only an existing exact admission without starting another IKE handshake', async () => {
  const { adapter, calls } = fixture();
  await adapter.connect(sample());
  const initiated = calls.filter((call) => call.args.includes('--initiate')).length;
  const result = await adapter.refresh(sample({ expiresAt: '2026-10-24T10:02:00Z' }));
  assert.equal(result.expiresAt, '2026-10-24T10:02:00Z');
  assert.equal(calls.filter((call) => call.args.includes('--initiate')).length, initiated);
  const changed = sample(); changed.applications[0].port = 8443;
  await assert.rejects(adapter.refresh(changed), /cannot change/u);
});

test('deferred IKE negotiation keeps all app and DNS grants empty until admission activation', async () => {
  const { adapter, calls, writes } = fixture();
  const result = await adapter.connect(sample({ deferApplicationAccess: true }));
  assert.equal(result.connected, true);
  assert.equal(result.applicationsBlocked, true);
  assert.match(writes.get('/var/lib/secure-transmission/client/state.json'), /awaiting_admission/u);
  assert.ok(calls.filter((call) => call.command.endsWith('/nft') && call.args[0] === '--file').every((call) => !call.options.stdin.includes('elements =')));
  assert.equal((await adapter.status(sample({ deferApplicationAccess: true }))).applicationsBlocked, true);
  const activated = await adapter.refresh(sample({ deferApplicationAccess: false, expiresAt: '2026-10-24T10:00:10Z' }));
  assert.equal(activated.applicationsBlocked, false);
  const grants = calls.filter((call) => call.command.endsWith('/nft') && call.args[0] === '--file').at(-1).options.stdin;
  assert.match(grants, /10\.80\.0\.2 \. 443 timeout 9000ms/u);
  assert.match(writes.get('/var/lib/secure-transmission/client/state.json'), /"phase":"connected"/u);
});

test('status detects changed firewall evidence and never opens grants to recover it', async () => {
  const { adapter, calls, writes } = fixture();
  await adapter.connect(sample());
  const applyCount = calls.filter((call) => call.command.endsWith('/nft') && call.args[0] === '--file').length;
  writes.set('/var/lib/secure-transmission/client/firewall-readback.sha256', 'f'.repeat(64));
  assert.equal((await adapter.status(sample())).enforced, false);
  assert.equal(calls.filter((call) => call.command.endsWith('/nft') && call.args[0] === '--file').length, applyCount);
});

test('connect never replaces an unrelated exact static host route', async () => {
  const { adapter, calls, routes } = fixture();
  routes.set('10.80.0.2/32', { dst: '10.80.0.2/32', dev: 'eth0', protocol: 'static', gateway: '192.0.2.254' });
  await assert.rejects(adapter.connect(sample()), /unrelated exact host route/u);
  assert.ok(!calls.some((call) => call.args[0] === 'route' && ['add', 'replace'].includes(call.args[1])));
  assert.ok(calls.some((call) => call.args.includes('--terminate')));
});

test('native status detects route drift even when the IKE SA remains established', async () => {
  const { adapter, routes } = fixture();
  await adapter.connect(sample());
  routes.set('10.80.0.2/32', { dst: '10.80.0.2/32', dev: 'eth0', protocol: '186', prefsrc: '10.82.0.1' });
  await assert.rejects(adapter.status(sample()), /no longer uses/u);
});

test('protected state rejects writable ancestors before network mutation', async () => {
  const { adapter, calls } = fixture();
  const original = adapter.fs.lstat;
  adapter.fs.lstat = async (path) => ({ ...await original(path), ...(path === '/var/lib' ? { mode: 0o777 } : {}) });
  await assert.rejects(adapter.protect(sample()), /non-writable ancestors/u);
  assert.equal(calls.length, 0);
});

test('disconnect retains kill switch and removes only routes on its own interface/protocol', async () => {
  const { adapter, calls } = fixture();
  assert.equal((await adapter.disconnect(sample())).enforced, true);
  const applyIndex = calls.findIndex((call) => call.args[0] === '--file');
  const terminateIndex = calls.findIndex((call) => call.args.includes('--terminate'));
  assert.ok(applyIndex < terminateIndex);
  assert.ok(calls.some((call) => call.args.join(' ') === 'route flush dev stxfrm0 proto 186'));
  assert.ok(!calls.some((call) => call.args.includes('ruleset')));
});

test('inspection is nonmutating and unsupported hosts cannot invoke Linux mutation', async () => {
  const adapter = new LinuxPlatform({ platform: 'win32' });
  assert.equal((await adapter.inspect()).available, false);
  await assert.rejects(adapter.protect(sample()), /root on Linux/u);
  await assert.rejects(adapter.createEnrollment({ deviceId: sample().deviceId, deviceDnsName: 'client.test', acceptanceMode: false }), /root on Linux/u);
});

// macOS ships LibreSSL at /usr/bin/openssl; the fixture needs OpenSSL 3 flags.
const fixtureOpenSsl = process.platform === 'win32' ? 'C:/Program Files/Git/usr/bin/openssl.exe'
  : (process.platform === 'darwin' && [
    '/opt/homebrew/opt/openssl@3/bin/openssl',
    '/usr/local/opt/openssl@3/bin/openssl',
  ].find((path) => existsSync(path))) || '/usr/bin/openssl';
test('certificate installation resumes exact public files after partial local persistence and rejects changed bytes', { skip: !existsSync(fixtureOpenSsl) }, async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'st-linux-cert-install-'));
  try {
    const openssl = (args) => execFileSync(fixtureOpenSsl, args, { cwd: workspace, stdio: 'ignore', timeout: 15000 });
    openssl(['req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-keyout', 'ca-private.pem', '-out', 'ca.pem', '-days', '1', '-subj', '/CN=Linux-Client-Test-CA', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
    openssl(['req', '-new', '-newkey', 'rsa:2048', '-noenc', '-keyout', 'issuer-private.pem', '-out', 'issuer.csr', '-subj', '/CN=Linux-Client-Test-Intermediate', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
    openssl(['x509', '-req', '-in', 'issuer.csr', '-CA', 'ca.pem', '-CAkey', 'ca-private.pem', '-set_serial', '2', '-out', 'issuer.pem', '-days', '1', '-copy_extensions', 'copy']);
    const identity = sample().credential.ikeIdentity;
    openssl(['req', '-new', '-newkey', 'rsa:2048', '-noenc', '-keyout', 'leaf-private.pem', '-out', 'leaf.csr', '-subj', `/CN=${identity}`, '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'keyUsage=critical,digitalSignature', '-addext', 'extendedKeyUsage=clientAuth', '-addext', `subjectAltName=DNS:${identity},DNS:client.example.test`]);
    openssl(['x509', '-req', '-in', 'leaf.csr', '-CA', 'issuer.pem', '-CAkey', 'issuer-private.pem', '-set_serial', '1', '-out', 'leaf.pem', '-days', '1', '-copy_extensions', 'copy']);
    const keyReference = '/var/lib/secure-transmission/client/enrollment-test/private.pem';
    const certificate = await readFile(join(workspace, 'leaf.pem'), 'utf8');
    const intermediate = await readFile(join(workspace, 'issuer.pem'), 'utf8'); const root = await readFile(join(workspace, 'ca.pem'), 'utf8');
    const issuer = [intermediate, root].join('\n');
    const files = new Map([[keyReference, await readFile(join(workspace, 'leaf-private.pem'))]]);
    const certificatePath = '/var/lib/secure-transmission/client/enrollment-test/certificate.pem';
    const caPath = '/var/lib/secure-transmission/client/enrollment-test/issuer.pem';
    let failIssuer = true;
    const filesystem = {
      mkdir: async () => {},
      readFile: async (path, encoding) => { if (!files.has(path)) throw Object.assign(new Error('missing'), { code: 'ENOENT' }); const value = files.get(path); return encoding ? value.toString() : value; },
      writeFile: async (path, value) => { if (path.startsWith(`${caPath}.`) && failIssuer) throw new Error('interrupted issuer write'); files.set(path, value); },
      open: async () => ({ sync: async () => {}, close: async () => {} }),
      rename: async (from, to) => { files.set(to, files.get(from)); files.delete(from); },
    };
    const adapter = new LinuxPlatform({ filesystem, clock: Date.now, platform: 'linux', getuid: () => 0 });
    adapter.protectedFile = async (path, directory) => { if (!directory && !files.has(path)) throw Object.assign(new Error('missing'), { code: 'ENOENT' }); };
    const response = { certificate_pem: certificate, chain_pem: [intermediate, root], keyReference };
    await assert.rejects(adapter.installCertificate(response), /interrupted issuer write/u);
    assert.equal(files.get(certificatePath), certificate);
    failIssuer = false;
    const installed = await adapter.installCertificate(response);
    assert.equal(installed.certificatePath, certificatePath);
    assert.equal(files.get(caPath), issuer);
    assert.deepEqual(await adapter.installCertificate(response), installed);
    const verified = await adapter.verifyCredential({ ...sample(), credential: installed });
    assert.deepEqual(verified.issuerPems.map((pem) => pem.trim()), [intermediate.trim(), root.trim()]);
    const stagedPath = await adapter.prepareSwanctl({ ...sample(), credential: installed }, verified);
    const stagedDirectory = stagedPath.slice(0, -'/swanctl.conf'.length);
    assert.equal(files.get(`${stagedDirectory}/x509ca/issuer-0.pem`).trim(), intermediate.trim());
    assert.equal(files.get(`${stagedDirectory}/x509ca/issuer-1.pem`).trim(), root.trim());
    assert.equal(files.get(`${stagedDirectory}/private/client.pem`), verified.keyPem);
    assert.match(files.get(stagedPath), /cacerts = .*issuer-1\.pem/u);
    files.set(certificatePath, 'different bytes');
    await assert.rejects(adapter.installCertificate(response), /differs from the pending/u);
  } finally {
    await rm(workspace, { recursive: true, force: true });
  }
});

test('extra or substituted resolver blocks refresh even when the commissioned server is present', async () => {
  const { adapter, calls } = fixture();
  await adapter.connect(sample());
  const run = adapter.run;
  for (const answer of ['10.80.0.53 192.0.2.9', '10.80.0.53 2001:db8::2', '10.80.0.53 10.80.0.53', '192.0.2.99']) {
    adapter.run = async (cmd, args, opts) => cmd.endsWith('/resolvectl') && args[0] === 'dns' && args.length === 2
      ? { code: 0, stdout: 'Link 3 (stxfrm0): ' + answer + '\n' } : run(cmd, args, opts);
    assert.equal((await adapter.status(sample())).protectedDns, false);
    const before = calls.length;
    await assert.rejects(adapter.refresh(sample()), { code: 'LINUX_REFRESH_UNPROTECTED' });
    assert.equal(calls.slice(before).some(call => call.args[0] === '--file'), false);
  }
});

test('bootstrap DNS cannot be used as a route to the app or protected DNS outside the tunnel', () => {
  for (const address of ['10.80.0.53', '10.80.0.2']) {
    assert.throws(() => validateLinuxPlan(sample({ bootstrapDnsServers: [address] }), NOW),
      { code: 'LINUX_ROUTE_SCOPE_CONFLICT' });
  }
});
