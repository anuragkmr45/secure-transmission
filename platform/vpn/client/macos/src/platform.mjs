import { spawn } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { lstat, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { dirname, isAbsolute, join } from 'node:path';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const DNS = /^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$/u;
const HEX = /^[a-f0-9]{64}$/u;
const ANCHOR = 'secure-transmission';
const RULE_FILE = '/private/etc/pf.anchors/secure-transmission';
const MAX_OUTPUT = 2 * 1024 * 1024;

function requireValue(condition, message) {
  if (!condition) { const error = new Error(message); error.code = 'MACOS_PLATFORM_REJECTED'; throw error; }
}
function ipv4(value) { return typeof value === 'string' && isIP(value) === 4; }
function port(value) { return Number.isInteger(value) && value >= 1 && value <= 65535; }
function safePath(value) { return typeof value === 'string' && isAbsolute(value) && !/[\0\r\n]/u.test(value); }

// Retain the entire public chain with the identity so a restarted client can
// present intermediates without relying on an air-gapped server's CA cache.
// The portable enrollment flow separately pins the final CA to deviceCaPath.
function validatedCertificateChain(pem, thumbprint, now) {
  requireValue(typeof pem === 'string' && Buffer.byteLength(pem) <= 294912,
    'The device certificate chain is missing or exceeds its limit.');
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/gu) ?? [];
  requireValue(blocks.length >= 2 && blocks.length <= 9
    && pem.replace(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/gu, '').trim() === '',
  'The device certificate chain must contain the leaf and its exact ordered issuers.');
  let certificates;
  try { certificates = blocks.map((block) => new X509Certificate(block)); }
  catch { requireValue(false, 'The device certificate chain contains an invalid certificate.'); }
  const hashes = certificates.map((certificate) => createHash('sha256').update(certificate.raw).digest('hex'));
  requireValue(HEX.test(thumbprint) && hashes[0] === thumbprint && new Set(hashes).size === hashes.length
    && !certificates[0].ca, 'The device certificate chain does not match its enrolled leaf.');
  for (const certificate of certificates) requireValue(Date.parse(certificate.validFrom) <= now
    && Date.parse(certificate.validTo) > now, 'The device certificate chain is not current.');
  for (let index = 0; index < certificates.length - 1; index += 1) {
    const child = certificates[index]; const issuer = certificates[index + 1];
    requireValue(issuer.ca && child.checkIssued(issuer) && child.verify(issuer.publicKey),
      'The device certificate chain has an invalid or reordered issuer.');
  }
  const root = certificates.at(-1);
  requireValue(root.checkIssued(root) && root.verify(root.publicKey),
    'The device certificate chain must end at its pinned self-signed root.');
  return certificates.map((certificate) => certificate.toString()).join('\n');
}

export function validateMacOSPlan(plan, now = Date.now(), { bootstrap = false } = {}) {
  requireValue(plan && plan.schemaVersion === 1 && UUID.test(plan.deviceId), 'Invalid macOS plan identity.');
  requireValue(plan.profile === 'classical-ikev2', 'Only the accepted classical IKEv2 profile is implemented.');
  requireValue(plan.deferApplicationAccess === undefined || typeof plan.deferApplicationAccess === 'boolean', 'Invalid admission phase.');
  requireValue(Number.isFinite(now) && Number.isFinite(Date.parse(plan.expiresAt))
    && Date.parse(plan.expiresAt) > now, 'The macOS policy plan has expired.');
  requireValue(HEX.test(plan.policySha256), 'A policy SHA-256 is required.');
  requireValue(plan.gateway && ipv4(plan.gateway.address) && plan.gateway.port === 500
    && DNS.test(plan.gateway.remoteIdentity), 'Invalid commissioned gateway.');
  requireValue(plan.tunnelInterface === 'auto' || /^utun\d{1,4}$/u.test(plan.tunnelInterface), 'A commissioned or discovered utun interface is required.');
  requireValue(bootstrap || (plan.credential && typeof plan.credential.ikeIdentity === 'string'
    && /^st-[a-f0-9]{32}-[a-z2-7]{26}$/u.test(plan.credential.ikeIdentity)
    && HEX.test(plan.credential.certificateThumbprintSha256)), 'A generation-bound certificate is required.');
  requireValue(bootstrap || plan.acceptanceMode === true || plan.credential.attested === true,
    'Production requires accepted platform attestation.');
  requireValue(Array.isArray(plan.applications) && (bootstrap || plan.applications.length > 0)
    && plan.applications.length <= 256 && plan.applications.every((app) => UUID.test(app.id)
      && ipv4(app.address) && ['tcp', 'udp'].includes(app.protocol) && port(app.port)), 'Invalid application endpoints.');
  requireValue(Array.isArray(plan.controlEndpoints) && plan.controlEndpoints.length <= 64
    && plan.controlEndpoints.every((endpoint) => ipv4(endpoint.address) && port(endpoint.port)), 'Invalid bootstrap endpoints.');
  requireValue(Array.isArray(plan.bootstrapDnsServers ?? []) && (plan.bootstrapDnsServers ?? []).length <= 8
    && (plan.bootstrapDnsServers ?? []).every(ipv4), 'Invalid bootstrap DNS servers.');
  requireValue(plan.dns && Array.isArray(plan.dns.servers) && plan.dns.servers.length > 0
    && plan.dns.servers.length <= 8 && plan.dns.servers.every(ipv4)
    && Array.isArray(plan.dns.domains) && plan.dns.domains.every((domain) => DNS.test(domain)), 'Invalid protected DNS configuration.');
  const outsideAddresses = new Set([plan.gateway.address, ...plan.controlEndpoints
    .filter((endpoint) => endpoint.port !== 53).map((endpoint) => endpoint.address)]);
  requireValue(plan.applications.every((app) => !outsideAddresses.has(app.address))
    && plan.dns.servers.every((server) => !outsideAddresses.has(server)),
  'Protected application/DNS addresses must not overlap the outside control or gateway route.');
  return plan;
}

// The first parent anchor MUST be quick; otherwise later host rules could
// override a deny made inside a child anchor.
export function rootAnchorIsFirst(rules) {
  const filters = String(rules).split(/\r?\n/u).map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#') && !/^(?:scrub|set|table|nat|rdr|binat)\b/u.test(line));
  return filters[0] === `anchor "${ANCHOR}" quick all`
    || filters[0] === `anchor "${ANCHOR}" quick`;
}

export function compileMacOSRules(plan, { connected = false, now = Date.now() } = {}) {
  validateMacOSPlan(plan, now, { bootstrap: !connected });
  const rules = [
    '# Secure Transmission owns this anchor only. IPv6 is denied by the final rule.',
    'pass out quick on lo0 all',
    'pass out quick inet proto udp from any port 68 to 255.255.255.255 port 67 keep state',
    `pass out quick inet proto udp from any to ${plan.gateway.address} port { 500, 4500 } keep state`,
    `pass out quick inet proto esp from any to ${plan.gateway.address} keep state`,
  ];
  for (const endpoint of plan.controlEndpoints) {
    if (connected && endpoint.port === 53) continue;
    rules.push(`pass out quick inet proto ${endpoint.port === 53 ? '{ tcp, udp }' : 'tcp'} from any to ${endpoint.address} port ${endpoint.port} keep state`);
  }
  if (!connected) for (const server of plan.bootstrapDnsServers ?? []) {
    rules.push(`pass out quick inet proto { tcp, udp } from any to ${server} port 53 keep state`);
  }
  if (connected) {
    requireValue(/^utun\d{1,4}$/u.test(plan.tunnelInterface), 'Resolve the native tunnel interface before activating application access.');
    for (const app of plan.applications) rules.push(`pass out quick on ${plan.tunnelInterface} inet proto ${app.protocol} from any to ${app.address} port ${app.port} keep state`);
    for (const server of plan.dns.servers) rules.push(`pass out quick on ${plan.tunnelInterface} inet proto { tcp, udp } from any to ${server} port 53 keep state`);
  }
  rules.push('block drop out quick all', '');
  return rules.join('\n');
}

function semanticRules(text) {
  return String(text).split(/\r?\n/u).map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#')).join('\n');
}

export async function runMacOSCommand(executable, args, { input = '', timeoutMs = 30_000 } = {}) {
  requireValue(process.platform === 'darwin', 'Native macOS operations require macOS.');
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, {
      shell: false, stdio: ['pipe', 'pipe', 'pipe'],
      env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C', LC_ALL: 'C', HOME: '/var/root' },
    });
    const chunks = { stdout: [], stderr: [] };
    let size = 0;
    let failure;
    const timer = setTimeout(() => { failure = new Error('The native macOS command timed out.'); child.kill('SIGKILL'); }, timeoutMs);
    for (const stream of ['stdout', 'stderr']) child[stream].on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_OUTPUT) { failure = new Error('Native macOS output exceeded its limit.'); child.kill('SIGKILL'); }
      else chunks[stream].push(chunk);
    });
    child.on('error', (error) => { clearTimeout(timer); reject(error); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (failure) reject(failure);
      else if (code !== 0) {
        const error = new Error(`Native macOS command failed (${code ?? 'signal'}): ${executable}`);
        error.stdout = Buffer.concat(chunks.stdout).toString('utf8');
        reject(error);
      }
      else resolve({ stdout: Buffer.concat(chunks.stdout).toString('utf8'), stderr: Buffer.concat(chunks.stderr).toString('utf8') });
    });
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}

export class MacOSPlatform {
  constructor({ helperPath, stateDirectory = '/private/var/db/secure-transmission/client',
    run = runMacOSCommand, caPath, allowedOrigins = [], teamIdentifier,
    identityReference, acceptanceMode = false, requestTimeoutMs = 5000,
    clock = Date.now, sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)) } = {}) {
    requireValue(safePath(helperPath) && safePath(stateDirectory), 'Absolute helper/state paths are required.');
    requireValue(caPath === undefined || safePath(caPath), 'An absolute CA path is required.');
    requireValue(Array.isArray(allowedOrigins) && allowedOrigins.every((origin) => {
      try { const url = new URL(origin); return url.protocol === 'https:' && url.origin === origin; } catch { return false; }
    }), 'Invalid commissioned HTTPS origins.');
    requireValue(teamIdentifier === undefined || /^[A-Z0-9]{10}$/u.test(teamIdentifier), 'Invalid Apple team identifier.');
    requireValue(Number.isInteger(requestTimeoutMs) && requestTimeoutMs >= 1000 && requestTimeoutMs <= 10000, 'Invalid native HTTPS deadline.');
    Object.assign(this, { helperPath, stateDirectory, run, caPath, allowedOrigins,
      teamIdentifier, identityReference, acceptanceMode, requestTimeoutMs, clock, sleep });
    this.applied = null;
  }

  async helper(operation, payload = {}) {
    await this.verifyHelperExecutable();
    let result;
    try { result = await this.run(this.helperPath, [], { input: `${JSON.stringify({ operation, payload })}\n` }); }
    catch (error) {
      let code;
      try { code = JSON.parse(error.stdout).error; } catch {}
      if (typeof code === 'string' && /^[a-z0-9_]{1,80}$/u.test(code)) {
        const failure = new Error(`Native macOS helper: ${code}`);
        failure.nativeCode = code;
        failure.code = `MACOS_${code.toUpperCase()}`;
        throw failure;
      }
      throw error;
    }
    const response = JSON.parse(result.stdout);
    requireValue(response && response.ok === true && response.result && typeof response.result === 'object',
      'The native macOS helper rejected the request.');
    return response.result;
  }

  async verifyHelperExecutable() {
    if (!this.acceptanceMode) requireValue(this.teamIdentifier, 'A commissioned Apple publisher team is required.');
    let current = this.helperPath;
    let executable = true;
    while (true) {
      const entry = await lstat(current);
      requireValue(!entry.isSymbolicLink() && (executable ? entry.isFile() : entry.isDirectory())
        && entry.uid === 0 && (entry.mode & 0o022) === 0,
      'The native macOS helper and all parent directories must be root-owned, regular and protected from group/other writes.');
      const parent = dirname(current);
      if (parent === current) break;
      current = parent;
      executable = false;
    }
    const publisher = this.teamIdentifier
      ? ` and anchor apple generic and certificate leaf[subject.OU] = "${this.teamIdentifier}"` : '';
    await this.run('/usr/bin/codesign', ['--verify', '--strict', '--test-requirement',
      `=identifier "com.hexmon.securetransmission.macos"${publisher}`, this.helperPath]);
  }

  async inspect() {
    const native = await this.helper('inspect');
    const parent = await this.run('/sbin/pfctl', ['-sr']);
    const info = await this.run('/sbin/pfctl', ['-s', 'info']);
    return { ...native, platform: 'macos', parentAnchorReady: rootAnchorIsFirst(parent.stdout),
      packetFilterEnabled: /Status:\s+Enabled/u.test(info.stdout), attested: false,
      productionAccepted: false };
  }

  async applyRules(plan, connected) {
    const rules = compileMacOSRules(plan, { connected, now: this.clock() });
    const parent = await this.run('/sbin/pfctl', ['-sr']);
    requireValue(rootAnchorIsFirst(parent.stdout), 'The first root PF rule must be the commissioned quick secure-transmission anchor.');
    const info = await this.run('/sbin/pfctl', ['-s', 'info']);
    requireValue(/Status:\s+Enabled/u.test(info.stdout), 'PF must be enabled by the commissioned boot configuration.');
    await this.run('/sbin/pfctl', ['-a', ANCHOR, '-n', '-f', '-'], { input: rules });
    await this.run('/sbin/pfctl', ['-a', ANCHOR, '-f', '-'], { input: rules });
    // Flush only states that can carry formerly permitted application flows.
    let previous = this.applied;
    if (!previous) {
      try { previous = await this.readEnforcement(); }
      catch (error) { if (error.code !== 'ENOENT') { await this.emergencyClose(); throw error; } }
    }
    const addresses = [...new Set([...plan.applications.map((app) => app.address), ...(previous?.applicationAddresses ?? [])])];
    requireValue(addresses.every(ipv4), 'Persisted PF application state is invalid.');
    for (const address of addresses) {
      try { await this.run('/sbin/pfctl', ['-k', '0.0.0.0/0', '-k', address]); }
      catch (error) { await this.emergencyClose(); throw error; }
    }
    const readback = await this.run('/sbin/pfctl', ['-a', ANCHOR, '-sr']);
    requireValue(readback.stdout.includes('block drop out quick all')
      && !/pass\s+out\s+(?:quick\s+)?all/u.test(readback.stdout), 'PF did not retain the default-drop anchor.');
    if (Date.parse(plan.expiresAt) <= this.clock()) {
      await this.emergencyClose();
      throw new Error('The policy lease expired during native PF application.');
    }
    this.applied = { deviceId: plan.deviceId, policySha256: plan.policySha256,
      rulesSha256: createHash('sha256').update(semanticRules(readback.stdout)).digest('hex'),
      expiresAt: plan.expiresAt, connected, tunnelInterface: plan.tunnelInterface,
      applicationAddresses: plan.applications.map((app) => app.address) };
    // Atomic regular-file replacement; never follow a site-provided state link.
    await mkdir(this.stateDirectory, { recursive: true, mode: 0o700 });
    const directory = await lstat(this.stateDirectory);
    requireValue(directory.isDirectory() && !directory.isSymbolicLink(), 'The state directory must be a real directory.');
    if (process.platform === 'darwin') requireValue(directory.uid === 0 && (directory.mode & 0o077) === 0,
      'The macOS state directory must be root-owned and private.');
    const target = join(this.stateDirectory, 'enforcement.json');
    const temporary = `${target}.${process.pid}.tmp`;
    await writeFile(temporary, `${JSON.stringify(this.applied)}\n`, { mode: 0o600, flag: 'wx' });
    await rename(temporary, target);
    // The install-time boot anchor deliberately remains deny-all. A reboot must
    // not restore permits from a prior authorization lease.
    return this.applied;
  }

  async protect(plan) {
    validateMacOSPlan(plan, this.clock(), { bootstrap: true });
    await this.applyRules(plan, false);
    return { enforced: true, protectedDns: false, connected: false };
  }

  async connect(plan) {
    validateMacOSPlan(plan, this.clock());
    requireValue(this.applied?.deviceId === plan.deviceId && this.applied.policySha256 === plan.policySha256
      && !this.applied.connected, 'Apply bootstrap containment before connecting.');
    const identityReference = plan.credential.identityReference ?? this.identityReference;
    requireValue(typeof identityReference === 'string' && identityReference.length > 0, 'A persistent keychain identity reference is required.');
    const prior = await this.helper('vpn-status');
    if (!['disconnected', 'invalid'].includes(prior.status)) await this.stopNativeVPN();
    await this.helper('configure-vpn', { gatewayAddress: plan.gateway.address,
      remoteIdentity: plan.gateway.remoteIdentity, ikeIdentity: plan.credential.ikeIdentity,
      identityReference, certificateThumbprintSha256: plan.credential.certificateThumbprintSha256,
      label: `Secure Transmission ${plan.deviceId}`, requireRevocation: !plan.acceptanceMode });
    await this.helper('start-vpn');
    try {
      for (let attempt = 0; attempt < 30; attempt += 1) {
        validateMacOSPlan(plan, this.clock());
        const native = await this.helper('vpn-status');
        if (native.connected) {
          requireValue(native.gatewayAddress === plan.gateway.address && native.ikeIdentity === plan.credential.ikeIdentity,
            'The native IKE peer or certificate identity does not match this connection.');
          const resolved = await this.resolvePlanInterface(plan);
          // Persist the actual interface while applications remain closed until
          // the portable core verifies exact mTLS gateway admission evidence.
          await this.applyRules(resolved, plan.deferApplicationAccess !== true);
          return await this.status(resolved);
        }
        await this.sleep(1000);
      }
      const error = new Error('The native IKEv2 connection did not become ready before its deadline.');
      error.code = 'NATIVE_STATE_LOST';
      throw error;
    } catch (error) {
      await this.emergencyClose().catch(() => {});
      await this.stopNativeVPN().catch(() => {});
      throw error;
    }
  }

  async status(plan) {
    validateMacOSPlan(plan, this.clock());
    requireValue(/^utun\d{1,4}$/u.test(plan.tunnelInterface), 'Use the resolved native interface for active-session status.');
    const native = await this.helper('vpn-status');
    const parent = await this.run('/sbin/pfctl', ['-sr']);
    const info = await this.run('/sbin/pfctl', ['-s', 'info']);
    const rules = await this.run('/sbin/pfctl', ['-a', ANCHOR, '-sr']);
    let saved = this.applied;
    if (!saved) saved = await this.readEnforcement();
    const enforced = rootAnchorIsFirst(parent.stdout) && /Status:\s+Enabled/u.test(info.stdout)
      && saved.deviceId === plan.deviceId && saved.policySha256 === plan.policySha256
      && saved.tunnelInterface === plan.tunnelInterface
      && typeof saved.expiresAt === 'string' && Number.isFinite(Date.parse(saved.expiresAt))
      && Date.parse(saved.expiresAt) > this.clock()
      && saved.rulesSha256 === createHash('sha256').update(semanticRules(rules.stdout)).digest('hex');
    const dns = await this.run('/usr/sbin/scutil', ['--dns']);
    const resolverBlocks = dns.stdout.split(/(?=resolver #\d+)/u);
    const protectedDns = native.connected && enforced
      && plan.dns.servers.every((server) => resolverBlocks.some((block) =>
        block.includes(`(${plan.tunnelInterface})`) && block.includes(`: ${server}`)));
    const exactNativePeer = native.gatewayAddress === plan.gateway.address
      && native.ikeIdentity === plan.credential.ikeIdentity;
    const routesProtected = native.connected && await this.routesAreProtected(plan);
    validateMacOSPlan(plan, this.clock());
    // The installed lease can be shorter than a caller's retained connecting
    // snapshot. Recheck after native readback too: a longer caller plan never
    // extends actual PF grants after an interrupted refresh/publication.
    const installedLeaseCurrent = Number.isFinite(Date.parse(saved.expiresAt)) && Date.parse(saved.expiresAt) > this.clock();
    return { connected: native.connected && exactNativePeer && enforced && protectedDns && routesProtected && installedLeaseCurrent,
      enforced: enforced && installedLeaseCurrent, protectedDns: protectedDns && installedLeaseCurrent,
      gatewayAddress: plan.gateway.address, ikeIdentity: plan.credential.ikeIdentity,
      tunnelInterface: plan.tunnelInterface, attested: plan.credential.attested === true,
      applicationsBlocked: !saved.connected, productionAccepted: false, nativeStatus: native.status };
  }

  async readEnforcement() {
    const path = join(this.stateDirectory, 'enforcement.json');
    const metadata = await lstat(path);
    requireValue(metadata.isFile() && !metadata.isSymbolicLink() && metadata.size <= 65536,
      'Persisted macOS enforcement state must be a bounded regular file.');
    if (process.platform === 'darwin') requireValue(metadata.uid === 0 && (metadata.mode & 0o077) === 0,
      'Persisted macOS enforcement state must be root-owned and private.');
    let state;
    try { state = JSON.parse(await readFile(path, 'utf8')); }
    catch { throw new Error('Persisted macOS enforcement state is invalid.'); }
    requireValue(state && UUID.test(state.deviceId) && HEX.test(state.policySha256)
      && HEX.test(state.rulesSha256) && typeof state.connected === 'boolean'
      && typeof state.expiresAt === 'string' && Number.isFinite(Date.parse(state.expiresAt))
      && (state.tunnelInterface === 'auto' || /^utun\d{1,4}$/u.test(state.tunnelInterface))
      && Array.isArray(state.applicationAddresses) && state.applicationAddresses.every(ipv4),
    'Persisted macOS enforcement state is invalid.');
    return state;
  }

  async resolvePlanInterface(plan) {
    const route = await this.run('/sbin/route', ['-n', 'get', plan.applications[0].address]);
    const observed = /interface:\s+(utun\d{1,4})(?:\s|$)/u.exec(route.stdout)?.[1];
    requireValue(observed && (plan.tunnelInterface === 'auto' || observed === plan.tunnelInterface),
      'The protected route is not bound to the commissioned tunnel interface.');
    const resolved = { ...plan, tunnelInterface: observed };
    requireValue(await this.routesAreProtected(resolved), 'The protected route is not bound to the commissioned tunnel interface.');
    return resolved;
  }

  async routesAreProtected(plan) {
    for (const address of [...new Set([...plan.applications.map((app) => app.address), ...plan.dns.servers])]) {
      const route = await this.run('/sbin/route', ['-n', 'get', address]);
      if (!new RegExp(`interface:\\s+${plan.tunnelInterface}(?:\\s|$)`, 'u').test(route.stdout)) return false;
    }
    // The native connection uses split IKE routing. Control-plane/admission
    // traffic must not be captured by the protected application tunnel.
    for (const address of [...new Set([plan.gateway.address, ...plan.controlEndpoints
      .filter((endpoint) => endpoint.port !== 53).map((endpoint) => endpoint.address)])]) {
      const route = await this.run('/sbin/route', ['-n', 'get', address]);
      if (new RegExp(`interface:\\s+${plan.tunnelInterface}(?:\\s|$)`, 'u').test(route.stdout)) return false;
    }
    return true;
  }

  async disconnect(plan) {
    // A disconnect closes application permits before asking the OS to stop IKE.
    let failure;
    try {
      if (Number.isFinite(Date.parse(plan?.expiresAt)) && Date.parse(plan.expiresAt) > this.clock()) {
        await this.applyRules(plan, false);
      } else {
        await this.emergencyClose();
      }
    } catch (error) {
      failure = error;
    }
    try { await this.stopNativeVPN(); }
    catch (error) { failure ??= error; }
    if (failure) throw failure;
    return { connected: false, enforced: true, protectedDns: false };
  }

  async refresh(plan) {
    validateMacOSPlan(plan, this.clock());
    let observed;
    try { observed = await this.status(plan); }
    catch (error) {
      try { await this.emergencyClose(); }
      finally { await this.stopNativeVPN().catch(() => {}); }
      throw error;
    }
    if (!observed.connected || !observed.enforced || !observed.protectedDns) {
      try { await this.emergencyClose(); }
      finally { await this.stopNativeVPN().catch(() => {}); }
      throw new Error('The macOS peer, PF anchor or protected DNS drifted.');
    }
    await this.applyRules(plan, plan.deferApplicationAccess !== true);
    return this.status(plan);
  }

  async emergencyClose() {
    const parent = await this.run('/sbin/pfctl', ['-sr']);
    requireValue(rootAnchorIsFirst(parent.stdout), 'The root PF containment anchor is unavailable.');
    const info = await this.run('/sbin/pfctl', ['-s', 'info']);
    if (!/Status:\s+Enabled/u.test(info.stdout)) await this.run('/sbin/pfctl', ['-E']);
    await this.run('/sbin/pfctl', ['-a', ANCHOR, '-f', '-'], {
      input: 'pass out quick on lo0 all\nblock drop out quick all\n',
    });
    // Existing state entries are evaluated before filter rules. Clearing them
    // on emergency closure prevents an old direct or tunnel flow bypassing the
    // new deny baseline. This is deliberately disruptive on this client host.
    await this.run('/sbin/pfctl', ['-F', 'states']);
    const applied = await this.run('/sbin/pfctl', ['-a', ANCHOR, '-sr']);
    const enabled = await this.run('/sbin/pfctl', ['-s', 'info']);
    requireValue(/Status:\s+Enabled/u.test(enabled.stdout)
      && applied.stdout.includes('block drop out quick all'), 'Emergency PF closure could not be verified.');
    this.applied = null;
    return { connected: false, enforced: true, protectedDns: false };
  }

  async stopNativeVPN() {
    let native = await this.helper('stop-vpn');
    for (let attempt = 0; attempt < 20; attempt += 1) {
      if (['disconnected', 'invalid'].includes(native.status)) return;
      await this.sleep(250);
      native = await this.helper('vpn-status');
    }
    const error = new Error('The native macOS VPN did not finish disconnecting; application access remains closed.');
    error.code = 'NATIVE_STATE_LOST';
    throw error;
  }

  async createEnrollment({ deviceId, deviceDnsName, acceptanceMode = this.acceptanceMode }) {
    requireValue(UUID.test(deviceId) && DNS.test(deviceDnsName), 'Invalid enrollment identity.');
    return this.helper('create-enrollment', { deviceId, deviceDnsName, acceptanceMode });
  }

  async installCertificate(issued, keyReference) {
    const chain = Array.isArray(issued.chain_pem) ? issued.chain_pem.join('\n') : issued.chain_pem;
    const certificateChainPem = validatedCertificateChain(`${issued.certificate_pem}\n${chain}`,
      issued.certificateThumbprintSha256, this.clock());
    const result = await this.helper('install-certificate', {
      certificate_pem: issued.certificate_pem,
      chain_pem: chain,
      ...(issued.ikeIdentity ? { ikeIdentity: issued.ikeIdentity } : {}),
      ...(issued.certificateThumbprintSha256 ? { certificateThumbprintSha256: issued.certificateThumbprintSha256 } : {}),
      keyReference,
    });
    requireValue(result.certificateThumbprintSha256 === issued.certificateThumbprintSha256
      && validatedCertificateChain(result.certificateChainPem, result.certificateThumbprintSha256, this.clock()) === certificateChainPem,
    'The installed native identity did not retain its exact validated certificate chain.');
    this.identityReference = result.identityReference;
    this.certificateChainPem = certificateChainPem;
    this.certificateThumbprintSha256 = result.certificateThumbprintSha256;
    return result;
  }

  async request({ url, method = 'GET', headers = {}, body, clientCertificate = false }) {
    const target = new URL(url);
    requireValue(target.protocol === 'https:' && !target.username && !target.password
      && this.allowedOrigins.includes(target.origin), 'The HTTPS origin is not commissioned.');
    requireValue(['GET', 'POST', 'PUT', 'DELETE'].includes(method), 'Unsupported HTTP method.');
    requireValue(this.caPath, 'A commissioned site CA file is required.');
    const ca = await readFile(this.caPath, 'utf8');
    const certificateChainPem = clientCertificate ? validatedCertificateChain(
      this.credential?.certificateChainPem ?? this.certificateChainPem,
      this.credential?.certificateThumbprintSha256 ?? this.certificateThumbprintSha256, this.clock()) : null;
    try {
      return await this.helper('http', { url: target.href, method, headers, body: body ?? null,
        clientCertificate, identityReference: this.identityReference ?? null,
        certificateChainPem,
        caCertificatePem: ca, requireRevocation: !this.acceptanceMode, timeoutMs: this.requestTimeoutMs });
    } catch (error) {
      if (['http_request_timeout', 'http_request_failed'].includes(error.nativeCode)) {
        error.code = error.nativeCode === 'http_request_timeout' ? 'HTTP_TIMEOUT' : 'HTTP_TRANSPORT_FAILED';
      }
      throw error;
    }
  }
}

export { RULE_FILE as MACOS_BOOT_RULE_FILE };
