import { spawn } from 'node:child_process';
import { createHash, createPrivateKey, randomUUID, X509Certificate } from 'node:crypto';
import * as fs from 'node:fs/promises';
import { isIP } from 'node:net';
import { posix } from 'node:path';

const { basename, dirname, isAbsolute, join } = posix;

const executable = Object.freeze({ nft: '/usr/sbin/nft', ip: '/usr/sbin/ip', swanctl: '/usr/sbin/swanctl', resolvectl: '/usr/bin/resolvectl', openssl: '/usr/bin/openssl' });
const TABLE = 'secure_transmission_client';
const CONNECTION = 'secure-transmission-client';
const CHILD = 'secure-transmission-app';
const MAX_OUTPUT = 1024 * 1024;
const NFT_APPLY_BUDGET_MS = 1000;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const DNS = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/u;
const IKE = /^st-[a-f0-9]{32}-[a-z2-7]{26}$/u;

export class LinuxPlatformError extends Error {
  constructor(code, message) { super(message); this.name = 'LinuxPlatformError'; this.code = code; }
}

function requireValue(condition, code, message) {
  if (!condition) throw new LinuxPlatformError(code, message);
}

function ipv4(value) { return typeof value === 'string' && isIP(value) === 4; }
function port(value) { return Number.isInteger(value) && value >= 1 && value <= 65535; }
function uid(value) { return Number.isInteger(value) && value >= 0 && value <= 4294967294; }
function safePath(value) {
  return typeof value === 'string' && isAbsolute(value) && /^\/[A-Za-z0-9._/-]+$/u.test(value)
    && !value.split('/').some((part) => part === '..' || part === '.') && !value.startsWith('//');
}

export function validateLinuxPlan(input, now = Date.now(), { bootstrap = false } = {}) {
  requireValue(input && typeof input === 'object' && !Array.isArray(input), 'LINUX_PLAN_INVALID', 'A commissioned Linux plan is required.');
  requireValue(input.schemaVersion === 1 && UUID.test(input.deviceId ?? ''), 'LINUX_PLAN_INVALID', 'The plan device identity is invalid.');
  requireValue(input.profile === 'classical-ikev2', 'LINUX_PROFILE_UNSUPPORTED', 'Only the commissioned classical IKEv2 profile is implemented.');
  requireValue(input.deferApplicationAccess === undefined || typeof input.deferApplicationAccess === 'boolean', 'LINUX_PLAN_INVALID', 'Deferred application access must be an explicit boolean.');
  requireValue(input.acceptanceMode === true, 'LINUX_PRODUCTION_ATTESTATION_UNAVAILABLE', 'Linux production hardware-key attestation and publisher acceptance are not commissioned; acceptanceMode must be explicit.');
  requireValue(ipv4(input.gateway?.address) && input.gateway?.port === 500 && DNS.test(input.gateway?.remoteIdentity ?? ''), 'LINUX_GATEWAY_INVALID', 'The gateway must have one fixed IPv4 address, IKEv2 port 500 and a valid identity.');
  requireValue(/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u.test(input.gateway?.id ?? ''), 'LINUX_GATEWAY_INVALID', 'The gateway ID is invalid.');
  requireValue(/^st[a-z0-9]{1,12}$/u.test(input.tunnelInterface ?? ''), 'LINUX_INTERFACE_INVALID', 'A dedicated st-prefixed XFRM interface is required.');
  const credential = input.credential ?? {};
  if (!bootstrap) {
    requireValue(['certificatePath', 'privateKeyPath', 'caPath'].every((key) => safePath(credential[key])), 'LINUX_CREDENTIAL_INVALID', 'Credential paths must be safe absolute paths.');
    requireValue(IKE.test(credential.ikeIdentity ?? '') && /^[a-f0-9]{64}$/u.test(credential.certificateThumbprintSha256 ?? ''), 'LINUX_CREDENTIAL_INVALID', 'The certificate-generation identity and fingerprint must be commissioned.');
    requireValue(credential.attested === false, 'LINUX_ATTESTATION_CLAIM_REJECTED', 'This file-key acceptance adapter cannot claim hardware attestation.');
    requireValue(Number.isSafeInteger(now) && now >= 0 && Number.isFinite(Date.parse(input.expiresAt))
      && Date.parse(input.expiresAt) > now && Date.parse(input.expiresAt) - now <= 3600000,
    'LINUX_LEASE_INVALID', 'The application lease must be current and bounded to one hour.');
    requireValue(/^[a-f0-9]{64}$/u.test(input.policySha256 ?? ''), 'LINUX_POLICY_INVALID', 'The plan must carry its policy SHA-256.');
  }
  requireValue(Array.isArray(input.applications) && input.applications.length <= 32 && input.applications.every((app) => UUID.test(app.id ?? '') && ipv4(app.address) && ['tcp', 'udp'].includes(app.protocol) && port(app.port)), 'LINUX_APPLICATION_INVALID', 'Application permissions must be exact IPv4/protocol/port tuples.');
  requireValue(Array.isArray(input.controlEndpoints) && input.controlEndpoints.length >= 1 && input.controlEndpoints.length <= 32 && input.controlEndpoints.every((endpoint) => ipv4(endpoint.address) && port(endpoint.port)), 'LINUX_CONTROL_INVALID', 'At least one exact control endpoint must be commissioned.');
  requireValue(Array.isArray(input.dns?.servers) && input.dns.servers.length >= 1 && input.dns.servers.length <= 4 && input.dns.servers.every(ipv4), 'LINUX_DNS_INVALID', 'Protected IPv4 DNS servers are required.');
  requireValue(Array.isArray(input.dns.domains) && input.dns.domains.length <= 16 && input.dns.domains.every((domain) => DNS.test(domain)), 'LINUX_DNS_INVALID', 'DNS route domains must be valid names.');
  const protectedAddresses = new Set([...input.applications.map((app) => app.address), ...input.dns.servers]);
  requireValue(!protectedAddresses.has(input.gateway.address)
    && input.controlEndpoints.every((endpoint) => !protectedAddresses.has(endpoint.address)),
  'LINUX_ROUTE_SCOPE_CONFLICT', 'Application and protected DNS routes cannot overlap gateway or bootstrap-control addresses.');
  const plan = structuredClone(input);
  plan.credential = structuredClone(credential);
  plan.userUid = input.userUid;
  plan.resolverUid = input.resolverUid;
  plan.bootstrapDnsServers = input.bootstrapDnsServers ?? [];
  plan.xfrmInterfaceId = input.xfrmInterfaceId ?? 4242;
  requireValue(new Set(plan.dns.servers).size === plan.dns.servers.length,
    'LINUX_DNS_INVALID', 'Protected DNS servers must be unique.');
  plan.viciSocketPath = input.viciSocketPath ?? '/run/charon/charon.vici';
  requireValue(uid(plan.userUid) && plan.userUid !== 0 && uid(plan.resolverUid) && plan.resolverUid !== 0, 'LINUX_UID_INVALID', 'Commission non-root desktop and resolver numeric UIDs.');
  requireValue(Array.isArray(plan.bootstrapDnsServers) && plan.bootstrapDnsServers.length <= 4 && plan.bootstrapDnsServers.every(ipv4), 'LINUX_DNS_INVALID', 'Bootstrap DNS permits require exact commissioned IPv4 addresses.');
  requireValue(plan.bootstrapDnsServers.every(address => !protectedAddresses.has(address)),
    'LINUX_ROUTE_SCOPE_CONFLICT', 'Bootstrap DNS cannot overlap protected routes.');
  requireValue(Number.isSafeInteger(plan.xfrmInterfaceId) && plan.xfrmInterfaceId > 0 && plan.xfrmInterfaceId <= 4294967295 && safePath(plan.viciSocketPath), 'LINUX_XFRM_INVALID', 'XFRM ID or VICI socket path is invalid.');
  return Object.freeze(plan);
}

export function compileNftables(plan, { connected = false, now = Date.now(), existing = false, safetyMarginMs = 0 } = {}) {
  const remaining = connected ? Date.parse(plan.expiresAt) - now - safetyMarginMs : 0;
  requireValue(!connected || Number.isSafeInteger(remaining) && remaining > 0 && remaining <= 3600000, 'LINUX_LEASE_INVALID', 'An expired or unbounded plan cannot be enforced.');
  const apps = (protocol) => plan.applications.filter((app) => app.protocol === protocol).map((app) => `${app.address} . ${app.port} timeout ${remaining}ms`).join(', ');
  const dns = connected ? plan.dns.servers.map((address) => `${address} timeout ${remaining}ms`).join(', ') : '';
  const control = plan.controlEndpoints.map((endpoint) => `    meta skuid { 0, ${plan.userUid} } ip daddr ${endpoint.address} tcp dport ${endpoint.port} accept\n    ip saddr ${endpoint.address} tcp sport ${endpoint.port} ct state established accept`).join('\n');
  const bootstrapDns = connected ? '' : plan.bootstrapDnsServers.map((address) => `    meta skuid { ${plan.userUid}, ${plan.resolverUid} } ip daddr ${address} udp dport 53 accept\n    meta skuid { ${plan.userUid}, ${plan.resolverUid} } ip daddr ${address} tcp dport 53 accept`).join('\n');
  const bootstrapReplies = connected ? '' : plan.bootstrapDnsServers.map((address) => `    ip saddr ${address} udp sport 53 ct state established accept\n    ip saddr ${address} tcp sport 53 ct state established accept`).join('\n');
  // No broad established-flow permit: every packet continues to match a live
  // exact tuple. Kernel timeouts withdraw access even if the service crashes.
  return `${existing ? `delete table inet ${TABLE}\n` : ''}table inet ${TABLE} {
  set app_tcp { type ipv4_addr . inet_service; flags timeout; ${connected && apps('tcp') ? `elements = { ${apps('tcp')} };` : ''} }
  set app_udp { type ipv4_addr . inet_service; flags timeout; ${connected && apps('udp') ? `elements = { ${apps('udp')} };` : ''} }
  set protected_dns { type ipv4_addr; flags timeout; ${dns ? `elements = { ${dns} };` : ''} }
  chain output {
    type filter hook output priority -200; policy drop;
    oifname "lo" accept
    meta nfproto ipv6 drop
    udp sport 68 udp dport 67 accept
    meta skuid 0 ip daddr ${plan.gateway.address} udp dport { 500, 4500 } accept
    meta skuid 0 ip daddr ${plan.gateway.address} ip protocol esp accept
${control.split('\n').filter((line) => line.includes('skuid')).join('\n')}
${bootstrapDns}
    oifname "${plan.tunnelInterface}" meta skuid ${plan.userUid} ip daddr . tcp dport @app_tcp accept
    oifname "${plan.tunnelInterface}" meta skuid ${plan.userUid} ip daddr . udp dport @app_udp accept
    oifname "${plan.tunnelInterface}" meta skuid ${plan.resolverUid} ip daddr @protected_dns udp dport 53 accept
    oifname "${plan.tunnelInterface}" meta skuid ${plan.resolverUid} ip daddr @protected_dns tcp dport 53 accept
  }
  chain input {
    type filter hook input priority -200; policy drop;
    iifname "lo" accept
    meta nfproto ipv6 drop
    udp sport 67 udp dport 68 accept
    ip saddr ${plan.gateway.address} udp sport { 500, 4500 } udp dport { 500, 4500 } accept
    ip saddr ${plan.gateway.address} ip protocol esp accept
${control.split('\n').filter((line) => !line.includes('skuid')).join('\n')}
${bootstrapReplies}
    iifname "${plan.tunnelInterface}" ip saddr . tcp sport @app_tcp ct state established accept
    iifname "${plan.tunnelInterface}" ip saddr . udp sport @app_udp ct state established accept
    iifname "${plan.tunnelInterface}" ip saddr @protected_dns udp sport 53 ct state established accept
    iifname "${plan.tunnelInterface}" ip saddr @protected_dns tcp sport 53 ct state established accept
    ip protocol icmp icmp type { destination-unreachable, time-exceeded } ct state related accept
  }
  chain forward { type filter hook forward priority -200; policy drop; }
}\n`;
}

export function compileSwanctl(plan) {
  const selectors = [...new Set([...plan.applications.map((app) => `${app.address}/32[${app.protocol}/${app.port}]`), ...plan.dns.servers.flatMap((address) => [`${address}/32[udp/53]`, `${address}/32[tcp/53]`])])];
  return `connections {
  ${CONNECTION} {
    version = 2
    local_addrs = %any
    remote_addrs = ${plan.gateway.address}
    proposals = aes256-sha384-prfsha384-ecp384
    vips = 0.0.0.0
    fragmentation = yes
    mobike = yes
    send_cert = always
    dpd_delay = 20s
    reauth_time = 55m
    local {
      auth = rsa-2048-sha256
      id = ${plan.credential.ikeIdentity}
      certs = ${plan.credential.certificatePath}
    }
    remote {
      auth = pubkey
      id = ${plan.gateway.remoteIdentity}
      cacerts = ${plan.credential.caPath}
      revocation = strict
    }
    children {
      ${CHILD} {
        local_ts = dynamic
        remote_ts = ${selectors.join(', ')}
        esp_proposals = aes256gcm16-ecp384
        if_id_in = ${plan.xfrmInterfaceId}
        if_id_out = ${plan.xfrmInterfaceId}
        mode = tunnel
        start_action = none
        close_action = none
        dpd_action = clear
        rekey_time = 45m
        life_time = 60m
      }
    }
  }
}

secrets {
  private-client {
    file = ${plan.credential.privateKeyPath}
  }
}\n`;
}

export function verifyDedicatedVici(output, event) {
  requireValue(typeof output === 'string' && Buffer.byteLength(output) <= MAX_OUTPUT, 'LINUX_VICI_RESPONSE_INVALID', 'The VICI inventory exceeds its limit.');
  for (const line of output.split(/\r?\n/u)) {
    if (!line.startsWith(`${event} event `)) continue;
    requireValue(line.startsWith(`${event} event {${CONNECTION} {`), 'LINUX_VICI_NOT_DEDICATED', 'This profile requires a dedicated VICI daemon; foreign connections or SAs cannot be replaced by the swanctl loaders.');
  }
}

export function parseRawSas(output) {
  requireValue(typeof output === 'string' && Buffer.byteLength(output) <= MAX_OUTPUT, 'LINUX_SA_INVALID', 'The strongSwan response exceeds its limit.');
  const prefix = 'list-sa event ';
  const events = output.split(/\r?\n/u).filter((line) => line.startsWith(prefix));
  requireValue(events.length <= 1, 'LINUX_SA_AMBIGUOUS', 'More than one matching IKE SA was returned.');
  if (!events.length) return null;
  const tokens = events[0].slice(prefix.length).match(/[{}\[\]]|[^{}\[\]\s]+/gu) ?? [];
  let offset = 0;
  function object(depth = 0) {
    requireValue(depth <= 8 && tokens[offset++] === '{', 'LINUX_SA_INVALID', 'Malformed strongSwan object.');
    const result = Object.create(null);
    while (offset < tokens.length && tokens[offset] !== '}') {
      const token = tokens[offset++];
      if (token.includes('=')) {
        const split = token.indexOf('='); const key = token.slice(0, split); let value = token.slice(split + 1);
        requireValue(key && !Object.hasOwn(result, key), 'LINUX_SA_INVALID', 'Duplicate strongSwan field.');
        if (!value && tokens[offset] === '[') {
          offset++; value = [];
          while (offset < tokens.length && tokens[offset] !== ']') value.push(tokens[offset++]);
          requireValue(tokens[offset++] === ']', 'LINUX_SA_INVALID', 'Malformed strongSwan array.');
        }
        result[key] = value;
      } else {
        requireValue(!Object.hasOwn(result, token), 'LINUX_SA_INVALID', 'Duplicate strongSwan section.');
        result[token] = object(depth + 1);
      }
    }
    requireValue(tokens[offset++] === '}', 'LINUX_SA_INVALID', 'Unterminated strongSwan object.');
    return result;
  }
  const parsed = object();
  requireValue(offset === tokens.length, 'LINUX_SA_INVALID', 'Unexpected strongSwan trailing data.');
  return parsed[CONNECTION] ?? null;
}

export function verifySa(sa, plan) {
  if (!sa) return false;
  requireValue(sa.state === 'ESTABLISHED' && sa.version === '2' && sa['local-id'] === plan.credential.ikeIdentity
    && sa['remote-id'] === plan.gateway.remoteIdentity && sa['remote-host'] === plan.gateway.address,
  'LINUX_SA_BINDING_MISMATCH', 'The established IKE SA does not match the commissioned peer and certificate identity.');
  requireValue(sa['encr-alg'] === 'AES_CBC' && sa['encr-keysize'] === '256' && sa['prf-alg'] === 'PRF_HMAC_SHA2_384' && sa['dh-group'] === 'ECP_384', 'LINUX_NEGOTIATION_REJECTED', 'The observed IKE proposal is not the commissioned classical profile.');
  const children = Object.values(sa['child-sas'] ?? {}).filter((child) => child.name === CHILD);
  requireValue(children.length === 1 && children[0].state === 'INSTALLED' && children[0].protocol === 'ESP'
    && children[0]['encr-alg'] === 'AES_GCM_16' && children[0]['encr-keysize'] === '256',
  'LINUX_NEGOTIATION_REJECTED', 'Exactly one installed approved ESP CHILD SA is required.');
  const localSelectors = children[0]['local-ts'];
  requireValue(Array.isArray(localSelectors) && localSelectors.length === 1 && typeof localSelectors[0] === 'string'
    && localSelectors[0].endsWith('/32') && ipv4(localSelectors[0].slice(0, -3)), 'LINUX_VIRTUAL_IP_INVALID', 'A single assigned IPv4 /32 tunnel source is required.');
  return true;
}

function assignedVirtualIp(sa) {
  return Object.values(sa['child-sas']).find((child) => child.name === CHILD)['local-ts'][0].slice(0, -3);
}

function tunnelAddresses(plan) { return [...new Set([...plan.applications.map((app) => app.address), ...plan.dns.servers])]; }
function ownedRoute(route, address, plan) {
  return route && [address, `${address}/32`].includes(route.dst) && route.dev === plan.tunnelInterface && String(route.protocol) === '186';
}

export function firewallReadbackDigest(text) {
  const document = JSON.parse(text);
  requireValue(Array.isArray(document.nftables), 'LINUX_FIREWALL_READBACK_INVALID', 'A native nftables JSON ruleset is required.');
  function stable(value) {
    if (Array.isArray(value)) return value.map(stable);
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).filter(([key]) => !['handle', 'expires', 'metainfo'].includes(key)).sort(([left], [right]) => left.localeCompare(right)).map(([key, entry]) => [key, stable(entry)]));
    return value;
  }
  return createHash('sha256').update(JSON.stringify(stable(document.nftables.filter((entry) => !entry.metainfo)))).digest('hex');
}

function grantScopeDigest(plan) {
  return createHash('sha256').update(JSON.stringify({ deviceId: plan.deviceId, gateway: plan.gateway,
    credential: plan.credential, applications: plan.applications, dns: plan.dns,
    userUid: plan.userUid, resolverUid: plan.resolverUid, tunnelInterface: plan.tunnelInterface,
    xfrmInterfaceId: plan.xfrmInterfaceId, profile: plan.profile })).digest('hex');
}

export async function runNative(command, args, { stdin, timeoutMs = 30000, allowFailure = false } = {}) {
  requireValue(Object.values(executable).includes(command), 'LINUX_COMMAND_REJECTED', 'The native command is not allow-listed.');
  return new Promise((resolveRun, reject) => {
    const child = spawn(command, args, { shell: false, cwd: '/', env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LANG: 'C', LC_ALL: 'C' }, stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = ''; let stderr = ''; let size = 0; let settled = false;
    const timer = setTimeout(() => { child.kill('SIGKILL'); finish(new LinuxPlatformError('LINUX_COMMAND_TIMEOUT', 'A native command timed out.')); }, timeoutMs);
    function finish(error, value) { if (settled) return; settled = true; clearTimeout(timer); error ? reject(error) : resolveRun(value); }
    for (const [stream, name] of [[child.stdout, 'stdout'], [child.stderr, 'stderr']]) stream.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_OUTPUT) { child.kill('SIGKILL'); finish(new LinuxPlatformError('LINUX_COMMAND_OUTPUT_LIMIT', 'Native command output exceeded its limit.')); return; }
      if (name === 'stdout') stdout += chunk.toString('utf8'); else stderr += chunk.toString('utf8');
    });
    child.on('error', () => finish(new LinuxPlatformError('LINUX_COMMAND_UNAVAILABLE', 'A required native command is unavailable.')));
    child.on('close', (code) => {
      if (code !== 0 && !allowFailure) finish(new LinuxPlatformError('LINUX_COMMAND_FAILED', `Native operation ${basename(command)} failed.`));
      else finish(null, { code, stdout, stderr });
    });
    child.stdin.on('error', () => {});
    child.stdin.end(stdin ?? '');
  });
}

export class LinuxPlatform {
  constructor({ run = runNative, filesystem = fs, stateDirectory = '/var/lib/secure-transmission/client', clock = Date.now, platform = process.platform, getuid = () => process.getuid?.() } = {}) {
    requireValue(safePath(stateDirectory), 'LINUX_STATE_INVALID', 'The state directory must be an absolute protected path.');
    this.run = run; this.fs = filesystem; this.stateDirectory = stateDirectory; this.clock = clock; this.platform = platform; this.getuid = getuid;
    this.serial = Promise.resolve();
  }
  async inspect() {
    if (this.platform !== 'linux') return { platform: 'linux', available: false, reason: 'LINUX_HOST_REQUIRED', productionReady: false };
    const details = {};
    for (const [name, binary] of Object.entries(executable)) {
      const args = name === 'ip' ? ['-Version'] : name === 'openssl' ? ['version'] : ['--version'];
      try { details[name] = (await this.run(binary, args)).code === 0; } catch { details[name] = false; }
    }
    let tpmPresent = false; let secureBootEnabled = false; let version = 'unknown'; let build = 'unknown';
    try { await this.fs.access('/sys/class/tpm/tpm0'); tpmPresent = true; } catch {}
    try {
      const entries = await this.fs.readdir('/sys/firmware/efi/efivars');
      const variable = entries.find((entry) => /^SecureBoot-[a-fA-F0-9-]+$/u.test(entry));
      if (variable) { const data = await this.fs.readFile(`/sys/firmware/efi/efivars/${variable}`); secureBootEnabled = data.length === 5 && data[4] === 1; }
    } catch {}
    try { version = (await this.fs.readFile('/etc/os-release', 'utf8')).match(/^VERSION_ID="?([^"\r\n]+)"?$/mu)?.[1] ?? 'unknown'; } catch {}
    try { build = (await this.fs.readFile('/proc/sys/kernel/osrelease', 'utf8')).trim(); } catch {}
    return { platform: 'linux', available: Object.values(details).every(Boolean), root: this.getuid() === 0, nativeDependencies: details, ipv6: 'denied', keyAttestation: 'unavailable', productionReady: false,
      tpmPresent, secureBootEnabled, os: { family: 'linux', version, build, architecture: process.arch === 'arm64' ? 'arm64' : 'x64' } };
  }
  assertHost() { requireValue(this.platform === 'linux' && this.getuid() === 0, 'LINUX_ROOT_REQUIRED', 'Native Linux client operations require root on Linux.'); }
  withLock(operation) {
    const running = this.serial.then(operation, operation); this.serial = running.catch(() => {}); return running;
  }
  async ensureState() {
    await this.fs.mkdir(this.stateDirectory, { recursive: true, mode: 0o700 });
    await this.protectedFile(this.stateDirectory, true);
  }
  async protectedFile(path, directory = false, secret = false) {
    requireValue(safePath(path), 'LINUX_FILE_UNTRUSTED', 'Protected native paths must be absolute without aliases.');
    let parent = dirname(path);
    while (parent !== '/') {
      const entry = await this.fs.lstat(parent);
      requireValue(entry.isDirectory() && !entry.isSymbolicLink() && entry.uid === 0 && (entry.mode & 0o022) === 0, 'LINUX_FILE_UNTRUSTED', 'Protected native paths require root-owned non-writable ancestors.');
      parent = dirname(parent);
    }
    const info = await this.fs.lstat(path);
    requireValue(!info.isSymbolicLink() && (directory ? info.isDirectory() : info.isFile()) && info.uid === 0 && (info.mode & 0o022) === 0, 'LINUX_FILE_UNTRUSTED', 'Native configuration and credential paths must be root-owned and not group/world writable.');
    if (!directory && (secret || path.includes('private'))) requireValue((info.mode & 0o077) === 0, 'LINUX_FILE_UNTRUSTED', 'Private keys must have mode 0600 or stricter.');
  }
  async writeProtected(name, content) {
    const destination = join(this.stateDirectory, name);
    const temporary = `${destination}.${process.pid}.${Date.now()}.tmp`;
    await this.fs.writeFile(temporary, content, { flag: 'wx', mode: 0o600 });
    const handle = await this.fs.open(temporary, 'r'); try { await handle.sync(); } finally { await handle.close(); }
    await this.fs.rename(temporary, destination);
  }
  async applyProtection(plan, connected) {
    const observed = await this.run(executable.nft, ['-j', 'list', 'table', 'inet', TABLE], { allowFailure: true });
    const checked = compileNftables(plan, { connected, now: this.clock(), existing: observed.code === 0 });
    await this.run(executable.nft, ['--check', '--file', '-'], { stdin: checked, timeoutMs: NFT_APPLY_BUDGET_MS });
    // nft element lifetimes start at kernel commit, not at source rendering.
    // Recalculate after checking and reserve the bounded transaction deadline.
    const source = compileNftables(plan, { connected, now: this.clock(), existing: observed.code === 0, safetyMarginMs: connected ? NFT_APPLY_BUDGET_MS : 0 });
    await this.run(executable.nft, ['--file', '-'], { stdin: source, timeoutMs: NFT_APPLY_BUDGET_MS });
    if (connected && Date.parse(plan.expiresAt) <= this.clock()) {
      await this.applyProtection(plan, false);
      throw new LinuxPlatformError('LINUX_LEASE_EXPIRED_DURING_APPLY', 'The application lease expired during native enforcement.');
    }
    await this.writeProtected('firewall.nft', source);
    const readback = await this.run(executable.nft, ['-j', 'list', 'table', 'inet', TABLE]);
    await this.writeProtected('firewall-readback.sha256', firewallReadbackDigest(readback.stdout));
  }
  async protect(input) {
    return this.withLock(async () => {
      this.assertHost(); const plan = validateLinuxPlan(input, this.clock(), { bootstrap: true }); await this.ensureState();
      await this.applyProtection(plan, false);
      await this.writeProtected('state.json', `${JSON.stringify({ phase: 'protected', deviceId: plan.deviceId })}\n`);
      return { enforced: true, connected: false, protectedDns: false };
    });
  }
  async connect(input) {
    return this.withLock(async () => {
      this.assertHost(); const plan = validateLinuxPlan(input, this.clock()); await this.ensureState();
      await this.applyProtection(plan, false);
      try {
        for (const path of [plan.credential.certificatePath, plan.credential.privateKeyPath, plan.credential.caPath]) await this.protectedFile(path);
        await this.protectedFile(plan.credential.privateKeyPath, false, true);
        const credentialData = await this.verifyCredential(plan);
        const socket = await this.fs.lstat(plan.viciSocketPath);
        requireValue(socket.isSocket() && socket.uid === 0 && (socket.mode & 0o022) === 0, 'LINUX_VICI_UNTRUSTED', 'The VICI socket must be root-owned and not group/world writable.');
        for (const event of ['list-conns', 'list-sa']) {
          const command = event === 'list-sa' ? '--list-sas' : '--list-conns';
          verifyDedicatedVici((await this.run(executable.swanctl, [command, '--raw', '--uri', `unix://${plan.viciSocketPath}`])).stdout, event);
        }
        const existing = await this.run(executable.ip, ['-j', '-d', 'link', 'show', 'dev', plan.tunnelInterface], { allowFailure: true });
        if (existing.code === 0) {
          const links = JSON.parse(existing.stdout);
          requireValue(links.length === 1 && links[0].linkinfo?.info_kind === 'xfrm' && Number(links[0].linkinfo?.info_data?.if_id) === plan.xfrmInterfaceId, 'LINUX_INTERFACE_CONFLICT', 'The interface name is already used by a different kernel object.');
        } else await this.run(executable.ip, ['link', 'add', plan.tunnelInterface, 'type', 'xfrm', 'if_id', String(plan.xfrmInterfaceId)]);
        await this.run(executable.ip, ['link', 'set', 'dev', plan.tunnelInterface, 'up']);
        const swanctlPath = await this.prepareSwanctl(plan, credentialData);
        await this.run(executable.swanctl, ['--load-creds', '--noprompt', '--file', swanctlPath, '--uri', `unix://${plan.viciSocketPath}`]);
        await this.run(executable.swanctl, ['--load-conns', '--file', swanctlPath, '--uri', `unix://${plan.viciSocketPath}`]);
        await this.run(executable.swanctl, ['--initiate', '--child', CHILD, '--ike', CONNECTION, '--timeout', '25', '--uri', `unix://${plan.viciSocketPath}`]);
        const sa = await this.observeSa(plan); requireValue(verifySa(sa, plan), 'LINUX_SA_UNAVAILABLE', 'An established exact IKE SA is required.');
        for (const address of tunnelAddresses(plan)) {
          const routes = JSON.parse((await this.run(executable.ip, ['-j', 'route', 'show', 'table', 'main', 'exact', `${address}/32`])).stdout);
          requireValue(Array.isArray(routes) && routes.length <= 1 && routes.every((route) => ownedRoute(route, address, plan)), 'LINUX_ROUTE_CONFLICT', 'An unrelated exact host route already owns a protected endpoint.');
          await this.run(executable.ip, ['route', routes.length ? 'replace' : 'add', `${address}/32`, 'dev', plan.tunnelInterface, 'src', assignedVirtualIp(sa), 'proto', '186']);
        }
        await this.run(executable.resolvectl, ['dns', plan.tunnelInterface, ...plan.dns.servers]);
        await this.run(executable.resolvectl, ['domain', plan.tunnelInterface, '~.', ...plan.dns.domains.map((domain) => `~${domain}`)]);
        await this.run(executable.resolvectl, ['default-route', plan.tunnelInterface, 'yes']);
        await this.run(executable.resolvectl, ['llmnr', plan.tunnelInterface, 'no']);
        await this.run(executable.resolvectl, ['mdns', plan.tunnelInterface, 'no']);
        const deferred = plan.deferApplicationAccess === true;
        await this.applyProtection(plan, !deferred);
        await this.writeProtected('state.json', `${JSON.stringify({ phase: deferred ? 'awaiting_admission' : 'connected', deviceId: plan.deviceId, expiresAt: plan.expiresAt, policySha256: plan.policySha256, grantScopeSha256: grantScopeDigest(plan) })}\n`);
        return { connected: true, enforced: true, protectedDns: true, applicationsBlocked: deferred, gatewayAddress: plan.gateway.address, ikeIdentity: plan.credential.ikeIdentity, tunnelInterface: plan.tunnelInterface, tunnelIp: assignedVirtualIp(sa), expiresAt: plan.expiresAt, productionReady: false };
      } catch (error) {
        let containmentError;
        try { await this.applyProtection(plan, false); } catch (failure) { containmentError = failure; }
        await this.run(executable.swanctl, ['--terminate', '--ike', CONNECTION, '--timeout', '5', '--uri', `unix://${plan.viciSocketPath}`], { allowFailure: true }).catch(() => {});
        await this.run(executable.resolvectl, ['revert', plan.tunnelInterface], { allowFailure: true }).catch(() => {});
        throw containmentError ?? error;
      }
    });
  }
  async verifyCredential(plan) {
    const certificatePem = await this.fs.readFile(plan.credential.certificatePath, 'utf8');
    const keyPem = await this.fs.readFile(plan.credential.privateKeyPath, 'utf8');
    const certificate = new X509Certificate(certificatePem);
    const key = createPrivateKey(keyPem);
    requireValue(certificate.checkPrivateKey(key) && certificate.fingerprint256.replaceAll(':', '').toLowerCase() === plan.credential.certificateThumbprintSha256
      && certificate.subject === `CN=${plan.credential.ikeIdentity}` && certificate.checkHost(plan.credential.ikeIdentity, { subject: 'never', wildcards: false }) === plan.credential.ikeIdentity
      && this.clock() >= Date.parse(certificate.validFrom) && this.clock() < Date.parse(certificate.validTo), 'LINUX_CREDENTIAL_MISMATCH', 'The native credential does not match the enrolled certificate identity.');
    const issuerPems = validateIssuerChain(certificate, await this.fs.readFile(plan.credential.caPath, 'utf8'), this.clock());
    return { certificatePem, keyPem, issuerPems };
  }
  async prepareSwanctl(plan, { certificatePem, keyPem, issuerPems }) {
    const relative = `swanctl-${plan.credential.certificateThumbprintSha256}`;
    const directory = join(this.stateDirectory, relative);
    for (const suffix of ['', '/private', '/x509', '/x509ca']) {
      await this.fs.mkdir(`${directory}${suffix}`, { recursive: true, mode: 0o700 });
      await this.protectedFile(`${directory}${suffix}`, true);
    }
    // swanctl scans these directories relative to --file. secrets.private.file
    // alone supplies decryption metadata and does not load an external key.
    await this.writeProtected(`${relative}/private/client.pem`, keyPem);
    await this.writeProtected(`${relative}/x509/client.pem`, certificatePem);
    for (let index = 0; index < issuerPems.length; index++) await this.writeProtected(`${relative}/x509ca/issuer-${index}.pem`, issuerPems[index]);
    const staged = { ...plan, credential: { ...plan.credential, certificatePath: join(directory, 'x509/client.pem'),
      privateKeyPath: join(directory, 'private/client.pem'), caPath: join(directory, `x509ca/issuer-${issuerPems.length - 1}.pem`) } };
    await this.writeProtected(`${relative}/swanctl.conf`, compileSwanctl(staged));
    return join(directory, 'swanctl.conf');
  }
  async observeSa(plan) {
    return parseRawSas((await this.run(executable.swanctl, ['--list-sas', '--ike', CONNECTION, '--raw', '--uri', `unix://${plan.viciSocketPath}`])).stdout);
  }
  async status(input) {
    this.assertHost(); const plan = validateLinuxPlan(input, this.clock(), { bootstrap: true });
    const firewall = await this.run(executable.nft, ['-j', 'list', 'table', 'inet', TABLE], { allowFailure: true });
    const evidence = { connected: false, enforced: false, protectedDns: false, gatewayAddress: plan.gateway.address, ikeIdentity: plan.credential.ikeIdentity, tunnelInterface: plan.tunnelInterface, productionReady: false };
    if (firewall.code !== 0) return evidence;
    const ruleset = JSON.parse(firewall.stdout).nftables ?? [];
    evidence.enforced = ['input', 'output', 'forward'].every((name) => ruleset.some((item) => item.chain?.table === TABLE && item.chain?.name === name && item.chain?.policy === 'drop'));
    await this.protectedFile(join(this.stateDirectory, 'firewall-readback.sha256'));
    const expectedDigest = (await this.fs.readFile(join(this.stateDirectory, 'firewall-readback.sha256'), 'utf8')).trim();
    evidence.enforced = evidence.enforced && /^[a-f0-9]{64}$/u.test(expectedDigest) && firewallReadbackDigest(firewall.stdout) === expectedDigest;
    if (!evidence.enforced || !Number.isFinite(Date.parse(plan.expiresAt)) || Date.parse(plan.expiresAt) <= this.clock()) return evidence;
    await this.protectedFile(join(this.stateDirectory, 'state.json'));
    const state = JSON.parse(await this.fs.readFile(join(this.stateDirectory, 'state.json'), 'utf8'));
    if (!['connected', 'awaiting_admission'].includes(state.phase) || state.grantScopeSha256 !== grantScopeDigest(plan) || Date.parse(state.expiresAt) <= this.clock()) return evidence;
    evidence.applicationsBlocked = state.phase === 'awaiting_admission';
    const links = JSON.parse((await this.run(executable.ip, ['-j', '-d', 'link', 'show', 'dev', plan.tunnelInterface])).stdout);
    requireValue(links.length === 1 && links[0].linkinfo?.info_kind === 'xfrm' && Number(links[0].linkinfo?.info_data?.if_id) === plan.xfrmInterfaceId, 'LINUX_INTERFACE_CONFLICT', 'The XFRM interface changed after admission.');
    const sa = await this.observeSa(plan); evidence.connected = verifySa(sa, plan);
    if (evidence.connected) {
      evidence.tunnelIp = assignedVirtualIp(sa);
      for (const address of tunnelAddresses(plan)) {
        const routes = JSON.parse((await this.run(executable.ip, ['-j', 'route', 'show', 'table', 'main', 'exact', `${address}/32`])).stdout);
        requireValue(Array.isArray(routes) && routes.length === 1 && ownedRoute(routes[0], address, plan) && routes[0].prefsrc === evidence.tunnelIp,
          'LINUX_ROUTE_DRIFT', 'A protected route no longer uses the exact XFRM interface and assigned tunnel source.');
      }
    }
    const dnsStatus = await this.run(executable.resolvectl, ['dns', plan.tunnelInterface], { allowFailure: true });
    const dnsLink = /^Link \d+ \(([^)]+)\):[ \t]+([^\r\n]+)$/u.exec(dnsStatus.stdout.trim());
    const observedServers = dnsLink?.[2].trim().split(/\s+/u) ?? [];
    evidence.protectedDns = evidence.connected && dnsStatus.code === 0 && dnsLink?.[1] === plan.tunnelInterface
      && observedServers.length === plan.dns.servers.length
      && plan.dns.servers.every(address => observedServers.includes(address));
    return evidence;
  }
  async refresh(input) {
    return this.withLock(async () => {
      this.assertHost(); const plan = validateLinuxPlan(input, this.clock());
      await this.protectedFile(join(this.stateDirectory, 'state.json'));
      const oldState = JSON.parse(await this.fs.readFile(join(this.stateDirectory, 'state.json'), 'utf8'));
      requireValue(['connected', 'awaiting_admission'].includes(oldState.phase) && oldState.grantScopeSha256 === grantScopeDigest(plan), 'LINUX_REFRESH_SCOPE_MISMATCH', 'Lease refresh cannot change the admitted device, gateway, credential or application scope.');
      const previous = { ...plan, expiresAt: oldState.expiresAt };
      const observed = await this.status(previous);
      requireValue(observed.connected && observed.enforced && observed.protectedDns, 'LINUX_REFRESH_UNPROTECTED', 'Lease refresh requires current native tunnel, firewall and protected DNS evidence.');
      try {
        const deferred = plan.deferApplicationAccess === true;
        await this.applyProtection(plan, !deferred);
        await this.writeProtected('state.json', `${JSON.stringify({ ...oldState, phase: deferred ? 'awaiting_admission' : 'connected', expiresAt: plan.expiresAt, policySha256: plan.policySha256 })}\n`);
        return { ...observed, applicationsBlocked: deferred, expiresAt: plan.expiresAt };
      } catch (error) {
        let containmentError;
        try { await this.applyProtection(plan, false); } catch (failure) { containmentError = failure; }
        await this.run(executable.swanctl, ['--terminate', '--ike', CONNECTION, '--timeout', '5', '--uri', `unix://${plan.viciSocketPath}`], { allowFailure: true }).catch(() => {});
        throw containmentError ?? error;
      }
    });
  }
  async disconnect(input) {
    return this.withLock(async () => {
      this.assertHost(); const plan = validateLinuxPlan(input, this.clock(), { bootstrap: true }); await this.ensureState();
      let containmentError;
      try { await this.applyProtection(plan, false); } catch (failure) { containmentError = failure; }
      const termination = await this.run(executable.swanctl, ['--terminate', '--ike', CONNECTION, '--timeout', '5', '--uri', `unix://${plan.viciSocketPath}`], { allowFailure: true });
      await this.run(executable.resolvectl, ['revert', plan.tunnelInterface], { allowFailure: true });
      await this.run(executable.ip, ['route', 'flush', 'dev', plan.tunnelInterface, 'proto', '186'], { allowFailure: true });
      await this.writeProtected('state.json', `${JSON.stringify({ phase: 'protected', deviceId: plan.deviceId })}\n`);
      if (containmentError) throw containmentError;
      return { connected: false, enforced: true, protectedDns: false, terminationConfirmed: termination.code === 0 };
    });
  }
  async createEnrollment({ deviceId, deviceDnsName, acceptanceMode }) {
    this.assertHost(); requireValue(acceptanceMode === true, 'LINUX_PRODUCTION_ATTESTATION_UNAVAILABLE', 'Software-key enrollment is acceptance-only.');
    requireValue(UUID.test(deviceId ?? '') && DNS.test(deviceDnsName ?? ''), 'LINUX_ENROLLMENT_INVALID', 'Valid device identity and DNS name are required.');
    await this.ensureState();
    const keyDirectory = join(this.stateDirectory, `enrollment-${deviceId}-${randomUUID()}`);
    await this.fs.mkdir(keyDirectory, { mode: 0o700 });
    const keyReference = join(keyDirectory, 'private.pem'); const csr = join(keyDirectory, 'request.der');
    await this.run(executable.openssl, ['req', '-new', '-newkey', 'rsa:3072', '-noenc', '-keyout', keyReference, '-outform', 'DER', '-out', csr, '-subj', `/CN=${deviceDnsName}`]);
    await this.fs.chmod(keyReference, 0o600);
    return { csrDer: (await this.fs.readFile(csr)).toString('base64url'), attestation: null, keyReference, privateKeyPath: keyReference };
  }
  async installCertificate({ certificate_pem, chain_pem, keyReference }) {
    this.assertHost(); requireValue(safePath(keyReference) && dirname(keyReference).startsWith(`${this.stateDirectory}/enrollment-`), 'LINUX_KEY_REFERENCE_INVALID', 'The issued certificate must use a key created by this client.');
    await this.protectedFile(keyReference);
    const certificate = new X509Certificate(certificate_pem);
    const identity = certificate.subject.startsWith('CN=') ? certificate.subject.slice(3) : '';
    requireValue(certificate.checkPrivateKey(createPrivateKey(await this.fs.readFile(keyReference))) && !certificate.ca
      && IKE.test(identity) && certificate.subjectAltName?.startsWith(`DNS:${identity}, `)
      && certificate.keyUsage?.includes('1.3.6.1.5.5.7.3.2')
      && this.clock() >= Date.parse(certificate.validFrom) && this.clock() < Date.parse(certificate.validTo),
    'LINUX_CREDENTIAL_MISMATCH', 'The issued credential must be a current client certificate bound to its enrollment key and generation identity.');
    const chains = validateIssuerChain(certificate, chain_pem, this.clock());
    const certificatePath = join(dirname(keyReference), 'certificate.pem'); const caPath = join(dirname(keyReference), 'issuer.pem');
    // A retry after a partial local install may reuse the same authenticated
    // public response, but must never replace a different credential silently.
    for (const [path, content] of [[certificatePath, certificate_pem], [caPath, chains.join('\n')]]) {
      try {
        await this.protectedFile(path);
        requireValue(await this.fs.readFile(path, 'utf8') === content, 'LINUX_CERTIFICATE_INSTALL_CONFLICT', 'An existing certificate file differs from the pending enrollment response.');
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
        const temporary = `${path}.${randomUUID()}.tmp`;
        await this.fs.writeFile(temporary, content, { flag: 'wx', mode: 0o600 });
        const handle = await this.fs.open(temporary, 'r'); try { await handle.sync(); } finally { await handle.close(); }
        await this.fs.rename(temporary, path);
      }
    }
    return { certificatePath, privateKeyPath: keyReference, caPath, ikeIdentity: certificate.subject.slice(3), certificateThumbprintSha256: createHash('sha256').update(certificate.raw).digest('hex'), attested: false };
  }
}

export { executable as LINUX_EXECUTABLES };

function validateIssuerChain(certificate, input, now) {
  const chains = Array.isArray(input) ? input : typeof input === 'string' ? input.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/gu) : [];
  requireValue(Array.isArray(chains) && chains.length >= 1 && chains.length <= 8, 'LINUX_ISSUER_CHAIN_INVALID', 'A bounded issuer certificate chain is required.');
  let previous = certificate;
  for (const pem of chains) {
    const issuer = new X509Certificate(pem);
    requireValue(issuer.ca && previous.checkIssued(issuer) && previous.verify(issuer.publicKey)
      && now >= Date.parse(issuer.validFrom) && now < Date.parse(issuer.validTo), 'LINUX_ISSUER_CHAIN_INVALID', 'The issuer chain is invalid or expired.');
    previous = issuer;
  }
  return chains;
}
