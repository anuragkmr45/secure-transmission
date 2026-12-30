import { randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { lstat, mkdir, readFile, rmdir, unlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonicalJson } from '../../../shared/signed-envelope-v2.mjs';
import { verifyAssertion } from './assertion.mjs';
import { allowedOrigins } from './config.mjs';
import { login } from './oidc.mjs';
import { NativeTransitionLock } from './native-transition.mjs';
import { NodeTransport, expectResponse } from './transport.mjs';
import { ClientError, SHA256, UUID, base64url, issuedCertificate, parseJson, privateDirectory, readProtected,
  requireCondition, sha256, writePrivateJson } from './security.mjs';

export async function platformFor(config) {
  requireCondition(process.platform === (config.platform === 'macos' ? 'darwin' : 'linux'), 'PLATFORM_MISMATCH', 'Run this configuration on its commissioned operating system.');
  if (config.platform === 'linux') {
    const { LinuxPlatform } = await import('../../linux/src/platform.mjs');
    return new LinuxPlatform({ stateDirectory: config.stateDirectory });
  }
  const { MacOSPlatform } = await import('../../macos/src/platform.mjs');
  return new MacOSPlatform({ helperPath: config.nativeHelperPath, stateDirectory: config.stateDirectory,
    caPath: config.caPath, allowedOrigins: allowedOrigins(config), teamIdentifier: config.appleTeamIdentifier,
    acceptanceMode: config.acceptanceMode, requestTimeoutMs: config.requestTimeoutMs });
}
function milliseconds() { return Date.now(); }
const delay = (duration) => new Promise((resolve) => setTimeout(resolve, duration));
const jsonBody = (response) => typeof response.body === 'string' ? parseJson(response.body) : response.body;

export function ipv4InCidr(address, cidr) {
  const match = /^(\d+\.\d+\.\d+\.\d+)\/(\d|[12]\d|3[0-2])$/u.exec(cidr ?? ''); if (!match) return false;
  const number = (value) => {
    const parts = value.split('.'); if (parts.length !== 4 || parts.some((part) => !/^(?:0|[1-9]\d{0,2})$/u.test(part) || Number(part) > 255)) return null;
    return parts.reduce((result, part) => ((result << 8) | Number(part)) >>> 0, 0);
  };
  const ip = number(address); const base = number(match[1]); const prefix = Number(match[2]); const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ip !== null && base !== null && ((base & mask) >>> 0) === base && ((ip & mask) >>> 0) === base;
}
export function validateCatalog(catalog, expectedId = null) {
  requireCondition(catalog && catalog.schemaVersion === 1 && catalog.deviceContext === 'certificate' && Array.isArray(catalog.items)
    && catalog.items.length <= 100 && Number.isFinite(Date.parse(catalog.generatedAt))
    && Math.abs(Date.now() - Date.parse(catalog.generatedAt)) <= 60000, 'CATALOG_INVALID', 'The application catalog is invalid or stale.');
  const ids = new Set();
  for (const item of catalog.items) {
    requireCondition(item && UUID.test(item.applicationId) && !ids.has(item.applicationId) && ['tcp', 'udp'].includes(item.protocol)
      && Number.isInteger(item.port) && item.port >= 1 && item.port <= 65535
      && ipv4InCidr(item.vip, `${item.vip}/32`) && Number.isSafeInteger(item.policyGeneration) && item.policyGeneration > 0
      && item.firewallGeneration === item.policyGeneration && ['available', 'unavailable'].includes(item.state), 'CATALOG_INVALID', 'The catalog contains an invalid or duplicate endpoint.');
    const launch = new URL(item.launchUri);
    requireCondition(launch.protocol === 'https:' && !launch.username && !launch.password && launch.hostname === item.fqdn
      && Number(launch.port || 443) === item.port, 'CATALOG_INVALID', 'The launch URI does not match its application endpoint.');
    ids.add(item.applicationId);
  }
  if (expectedId) {
    const selected = catalog.items.filter((item) => item.applicationId === expectedId && item.state === 'available');
    requireCondition(selected.length === 1, 'APPLICATION_NOT_AUTHORIZED', 'The selected application is not currently available to this user and device.');
    return selected[0];
  }
  return catalog.items;
}

export class PortableClient {
  constructor(config, platform, { transport, authenticate = login, clock = milliseconds, sleep = delay, event = () => {} } = {}) {
    this.config = config; this.rawPlatform = platform; this.clock = clock; this.sleep = sleep; this.event = event; this.authenticate = authenticate;
    this.nativeTransition = new NativeTransitionLock(config.stateDirectory);
    this.recovering = false;
    const coordinated = new Set(['protect', 'connect', 'status', 'refresh', 'disconnect']);
    this.platform = new Proxy(platform, { get: (target, name) => {
      const method = Reflect.get(target, name);
      if (typeof method !== 'function') return method;
      if (!coordinated.has(name)) return method.bind(target);
      // Keep raw methods intact: refresh may call its own status.
      return (...args) => this.nativeOperation(() => method.apply(target, args));
    } });
    this.transport = transport ?? (config.platform === 'macos' ? platform : new NodeTransport(config));
    this.credential = null; this.session = null; this.activePlan = null;
  }
  path(name) { return join(this.config.stateDirectory, name); }
  async nativeOperation(operation) {
    const checkRecovery = async () => {
      if (this.recovering) return;
      try { await lstat(this.path('recovery.lock')); throw new ClientError('CLIENT_BUSY', 'Recovery owns the endpoint native transition.'); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
    };
    await checkRecovery();
    return this.nativeTransition.run(async () => { await checkRecovery(); return operation(); });
  }
  async initialize() {
    await privateDirectory(this.config.stateDirectory);
    try { this.credential = parseJson(await readProtected(this.path('credential.json'), { secret: true })); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (this.credential) {
      requireCondition(this.credential.deviceId === this.config.deviceId && SHA256.test(this.credential.certificateThumbprintSha256)
        && /^st-[a-f0-9]{32}-[a-z2-7]{26}$/u.test(this.credential.ikeIdentity), 'DEVICE_CREDENTIAL_INVALID', 'Stored credential is not bound to this device.');
      this.transport.credential = this.credential;
      if (this.config.platform === 'macos') this.platform.identityReference = this.credential.identityReference;
    }
  }
  async exclusive(operation) {
    const lock = this.path('session.lock');
    let ownsOperation = false;
    try { await mkdir(lock, { mode: 0o700 }); } catch (error) { if (error.code === 'EEXIST') throw new ClientError('CLIENT_BUSY', 'Another enrollment or connection owns this client.'); throw error; }
    try {
      try { await lstat(this.path('recovery.lock')); throw new ClientError('CLIENT_BUSY', 'Recovery currently owns this client.'); }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      await writePrivateJson(this.path('operation.json'), { ownerPid: process.pid, operationId: randomUUID(), expiresAt: new Date(this.clock() + 600000).toISOString() });
      ownsOperation = true;
      return await operation();
    } finally { if (ownsOperation) await unlink(this.path('operation.json')).catch(() => {}); await rmdir(lock); }
  }
  api(path) { return new URL(`/api/v1/${path}`, this.config.brokerOrigin).href; }
  async request(path, { body, method = body === undefined ? 'GET' : 'POST', authenticated = false, origin = this.config.brokerOrigin, expected = [200], mtls = true } = {}) {
    const headers = {};
    if (authenticated) {
      requireCondition(this.session && Date.parse(this.session.expiresAt) > this.clock(), 'USER_SESSION_REQUIRED', 'Authenticate again before accessing applications.');
      headers.cookie = `st_session=${this.session.cookie}`;
      if (method !== 'GET') { headers['x-csrf-token'] = this.session.csrf; headers.origin = this.config.brokerOrigin; }
    }
    return expectResponse(this.transport, { url: new URL(`/api/v1/${path}`, origin).href, method, headers, body, clientCertificate: mtls }, expected);
  }
  plan(gateway = this.config.gateways[0], applications = [], lifetimeMs = 90000) {
    const credential = this.credential ?? { certificatePath: this.path('unenrolled-certificate.pem'), privateKeyPath: this.path('unenrolled-private.pem'), caPath: this.config.deviceCaPath, attested: false };
    const scope = { schemaVersion: 1, deviceId: this.config.deviceId, gateway, credential, applications,
      controlEndpoints: this.config.controlEndpoints, dns: this.config.dns, bootstrapDnsServers: this.config.bootstrapDnsServers ?? [],
      tunnelInterface: this.config.tunnelInterface, profile: 'classical-ikev2', acceptanceMode: this.config.acceptanceMode, ...this.config.native };
    return { ...scope, policySha256: sha256(canonicalJson(scope)), expiresAt: new Date(Math.min(this.clock() + lifetimeMs,
      this.session ? Date.parse(this.session.expiresAt) : Infinity, this.credential?.notAfter ? Date.parse(this.credential.notAfter) : Infinity)).toISOString() };
  }
  assertAcceptanceLane() {
    requireCondition(this.config.acceptanceMode === true, 'PRODUCTION_ACCEPTANCE_REQUIRED', 'macOS/Linux native release, attestation and boot containment require commissioned target acceptance; use only the explicit isolated acceptance lane.');
  }
  async prepareEnrollment() {
    this.assertAcceptanceLane();
    try {
      await readProtected(this.path('pending-enrollment.json'), { secret: true });
      throw new ClientError('ENROLLMENT_PENDING', 'A pending CSR/key already exists; finish or recover that enrollment before creating another.');
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const pending = await this.platform.createEnrollment({ deviceId: this.config.deviceId, deviceDnsName: this.config.deviceDnsName, acceptanceMode: true });
    base64url(pending.csrDer, 128, 65536);
    requireCondition(typeof pending.keyReference === 'string' && pending.keyReference.length > 0, 'KEY_REFERENCE_INVALID', 'Native enrollment did not return a key reference.');
    await writePrivateJson(this.path('pending-enrollment.json'), { ...pending, deviceId: this.config.deviceId, createdAt: new Date(this.clock()).toISOString() });
    return { deviceId: this.config.deviceId, csrDer: pending.csrDer, csrSha256: sha256(base64url(pending.csrDer)), attested: false };
  }
  async enroll({ bootstrapFile, attestationFile, renewal = false } = {}) {
    this.assertAcceptanceLane();
    requireCondition(this.credential?.status !== 'revoked', 'DEVICE_CREDENTIAL_REVOKED', 'A revoked credential cannot be reactivated by enrollment recovery.');
    let cached;
    try { cached = parseJson(await readProtected(this.path('pending-issued.json'), { secret: true })); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (!cached && !renewal) requireCondition(!this.credential, 'DEVICE_ALREADY_ENROLLED', 'Use renewal for an enrolled device.');
    if (!cached && renewal) requireCondition(this.credential && this.credential.status !== 'revoked', 'DEVICE_NOT_ENROLLED', 'A current enrolled credential is required.');
    if (cached) requireCondition(cached.deviceId === this.config.deviceId && cached.renewal === renewal
      && cached.pending?.deviceId === this.config.deviceId, 'ENROLLMENT_CACHE_INVALID', 'The retained issued credential does not match this device or lifecycle operation.');
    await this.platform.protect(this.plan());
    let pending = cached?.pending;
    if (!pending) {
      try { pending = parseJson(await readProtected(this.path('pending-enrollment.json'), { secret: true })); }
      catch (error) { if (error.code !== 'ENOENT') throw error; await this.prepareEnrollment(); pending = parseJson(await readProtected(this.path('pending-enrollment.json'), { secret: true })); }
    }
    requireCondition(pending.deviceId === this.config.deviceId && (cached || this.clock() - Date.parse(pending.createdAt) < 3600000)
      && Date.parse(pending.createdAt) <= this.clock(), 'ENROLLMENT_EXPIRED', 'Prepare a fresh device enrollment request.');
    base64url(pending.csrDer, 128, 65536);
    let issuedResponse = cached?.issued;
    if (!issuedResponse) {
      const attestation = attestationFile ? parseJson(await readProtected(attestationFile, { secret: true })) : null;
      const headers = {};
      if (!renewal) {
        const bootstrap = (await readProtected(bootstrapFile, { secret: true, maximumBytes: 4096 })).trim();
        requireCondition(/^stb1\.[A-Za-z0-9._-]+$/u.test(bootstrap), 'BOOTSTRAP_INVALID', 'Bootstrap authorization file is malformed.'); headers.authorization = `Bearer ${bootstrap}`;
      }
      const body = { device_id: this.config.deviceId, csr_der: pending.csrDer, attestation,
        ...(renewal ? { current_certificate_thumbprint_sha256: this.credential.certificateThumbprintSha256 } : {}) };
      const response = await expectResponse(this.transport, { url: new URL(`/api/v1/device-certificates/${renewal ? 'renew' : 'enroll'}`, this.config.enrollmentOrigin).href,
        method: 'POST', headers, body, clientCertificate: renewal });
      issuedResponse = jsonBody(response);
    }
    const issued = issuedCertificate(issuedResponse, this.config.deviceId);
    const anchor = new X509Certificate(await readProtected(this.config.deviceCaPath));
    const root = new X509Certificate(issued.chain_pem.at(-1));
    requireCondition(sha256(anchor.raw) === sha256(root.raw), 'CERTIFICATE_ANCHOR_REJECTED', 'The issued device chain does not end at the commissioned device CA.');
    // Retain public issued bytes and the native key reference before local
    // activation. A retry after a local crash must not reuse a consumed bearer.
    if (!cached) await writePrivateJson(this.path('pending-issued.json'), { deviceId: this.config.deviceId, pending, renewal, issued: issuedResponse });
    const installed = await this.platform.installCertificate({ ...issued, keyReference: pending.keyReference }, pending.keyReference);
    this.credential = { ...installed, status: 'active', deviceId: this.config.deviceId, notAfter: issued.notAfter,
      certificateThumbprintSha256: issued.certificateThumbprintSha256, ikeIdentity: issued.ikeIdentity, attested: false };
    await writePrivateJson(this.path('credential.json'), this.credential);
    await unlink(this.path('pending-enrollment.json')).catch((error) => { if (error.code !== 'ENOENT') throw error; });
    await unlink(this.path('pending-issued.json'));
    this.transport.credential = this.credential;
    return { deviceId: this.config.deviceId, certificateThumbprintSha256: this.credential.certificateThumbprintSha256, expiresAt: issued.notAfter, attested: false };
  }
  async login(options) {
    const tokens = await this.authenticate(this.config, this.transport, options);
    const response = await this.request('auth/oidc/session', { body: { id_token: tokens.idToken, access_token: tokens.accessToken } });
    const body = jsonBody(response); const cookies = response.headers['set-cookie'] ?? response.headers['Set-Cookie'];
    const candidates = (Array.isArray(cookies) ? cookies : [cookies]).filter((cookie) => typeof cookie === 'string');
    const cookieMatches = candidates.map((cookie) => /^st_session=(st_session_[A-Za-z0-9_-]{43});/u.exec(cookie)).filter(Boolean);
    requireCondition(cookieMatches.length === 1 && /^[A-Za-z0-9_-]{43}$/u.test(body.csrf_token)
      && body.identity?.id === tokens.subject && Date.parse(body.expires_at) > this.clock(), 'BROKER_SESSION_REJECTED', 'Broker session is missing or not bound to the authenticated user.');
    this.session = { cookie: cookieMatches[0][1], csrf: body.csrf_token, subject: tokens.subject,
      expiresAt: new Date(Math.min(Date.parse(body.expires_at), Date.parse(tokens.expiresAt))).toISOString() };
  }
  async posture(plan, nativeStatus = { enforced: true, protectedDns: false }) {
    requireCondition(this.credential, 'DEVICE_NOT_ENROLLED', 'Enroll this device before reporting posture.');
    const status = jsonBody(await this.request(`devices/${this.config.deviceId}/posture/check-ins`));
    requireCondition(status.device_id === this.config.deviceId && Number.isSafeInteger(status.next_generation) && status.next_generation >= 1,
      'POSTURE_GENERATION_INVALID', 'The broker posture generation is invalid.');
    const observed = await this.platform.inspect();
    const executablePath = fileURLToPath(new URL('../bin/secure-transmission.mjs', import.meta.url));
    const os = observed.os ?? { family: this.config.platform, version: observed.osVersion ?? 'unknown', build: observed.osBuild ?? 'unknown', architecture: process.arch === 'arm64' ? 'arm64' : 'x64' };
    const result = jsonBody(await this.request(`devices/${this.config.deviceId}/posture/check-ins`, { expected: [201], body: {
      device_id: this.config.deviceId, generation: status.next_generation, nonce: randomBytes(32).toString('base64url'),
      observed_at: new Date(this.clock()).toISOString(), certificate_thumbprint_sha256: this.credential.certificateThumbprintSha256,
      measurements: { installation_binding_sha256: this.config.installationBindingSha256, hardware_identity_hmac_sha256: null,
        tpm_present: observed.tpmPresent === true, tpm_ek_public_sha256: null, secure_boot_enabled: observed.secureBootEnabled === true,
        os: { ...os, family: this.config.platform }, client: { version: '0.1.0', executable_sha256: sha256(await readFile(executablePath)) },
        traffic_protection: { engine: this.config.platform === 'linux' ? 'nftables' : 'pf', enforced: nativeStatus.enforced === true, policy_sha256: plan.policySha256 },
        protected_dns: { enforced: nativeStatus.protectedDns === true, policy_sha256: sha256(canonicalJson(plan.dns)) }, network_identity_hmac_sha256: null } } }));
    requireCondition(result.report && result.report.assessment !== 'quarantine' && result.report.auto_quarantined !== true
      && result.device?.status === 'active' && result.device?.posture_state === 'compliant', 'POSTURE_REJECTED', 'The broker rejected or quarantined this device.');
  }
  async catalog(options = {}) {
    this.assertAcceptanceLane(); requireCondition(this.credential && this.credential.status !== 'revoked', 'DEVICE_NOT_ENROLLED', 'Enroll this device before login.');
    const plan = this.plan(); const protection = await this.platform.protect(plan); await this.posture(plan, protection);
    await this.login(options);
    return validateCatalog(jsonBody(await this.request('client/applications', { authenticated: true })));
  }
  async establish(applicationId, gateway) {
    await this.requireNoStopRequest();
    const catalog = jsonBody(await this.request('client/applications', { authenticated: true }));
    const selected = validateCatalog(catalog, applicationId);
    const tunnelInstanceId = randomUUID(); const clientNonce = randomBytes(32).toString('base64url');
    const assertion = jsonBody(await this.request('tunnel/assertions', { authenticated: true, body: {
      application_id: applicationId, tunnel_instance_id: tunnelInstanceId, client_nonce: clientNonce, gateway_id: gateway.id } }));
    let highWater = {};
    try { highWater = parseJson(await readProtected(this.path('policy-high-water.json'), { secret: true })); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const checked = await verifyAssertion(assertion, { userId: this.session.subject, deviceId: this.config.deviceId, applicationId,
      gatewayId: gateway.id, tunnelInstanceId, clientNonce, certificateThumbprintSha256: this.credential.certificateThumbprintSha256,
      dnsServers: this.config.dns.servers, minimumGeneration: Math.max(1, highWater[gateway.id] ?? 0) }, this.config.assertionTrust, this.clock());
    requireCondition(ipv4InCidr(selected.vip, checked.networks[0]), 'APPLICATION_SCOPE_REJECTED', 'The application is outside its signed protected network.');
    highWater[gateway.id] = checked.generation; await writePrivateJson(this.path('policy-high-water.json'), highWater);
    const applications = [{ id: applicationId, address: selected.vip, protocol: selected.protocol, port: selected.port }];
    const plan = this.plan(gateway, applications, Math.min(90000, checked.expiresAt - this.clock()));
    plan.deferApplicationAccess = true;
    await this.nativeOperation(async () => {
      await this.rawPlatform.protect(plan); this.activePlan = plan; await this.saveSession('connecting');
    });
    const identity = `${tunnelInstanceId}.${clientNonce}`;
    await expectResponse(this.transport, { url: new URL('/admissions', gateway.admissionOrigin).href, method: 'POST', clientCertificate: true,
      body: { device_id: this.config.deviceId, remote_identity: identity, assertion: assertion.assertion } }, [204]);
    await this.nativeOperation(async () => {
      const connected = await this.rawPlatform.connect(plan);
      requireCondition(connected.connected && connected.enforced && connected.protectedDns, 'NATIVE_ENFORCEMENT_REJECTED', 'The tunnel, native traffic policy or protected DNS is not verified.');
      if (this.config.platform === 'macos') {
        requireCondition(/^utun[0-9]{1,4}$/u.test(connected.tunnelInterface ?? '')
          && (this.config.tunnelInterface === 'auto' || connected.tunnelInterface === this.config.tunnelInterface),
        'NATIVE_INTERFACE_REJECTED', 'The native VPN did not resolve the exact protected tunnel interface.');
        plan.tunnelInterface = connected.tunnelInterface;
      }
      this.activePlan = plan; await this.saveSession('connecting', { nativeReady: true });
    });
    const proofDeadline = Math.min(checked.expiresAt, this.clock() + 10000); let proven = false;
    while (this.clock() < proofDeadline) {
      try {
        const evidence = jsonBody(await expectResponse(this.transport, { url: new URL('/admission-evidence', gateway.admissionOrigin).href,
          method: 'POST', clientCertificate: true, body: { device_id: this.config.deviceId, remote_identity: identity, certificate_thumbprint_sha256: this.credential.certificateThumbprintSha256 } }));
        requireCondition(evidence.kind === 'secure-transmission.ike-admission-evidence.v1' && evidence.device_id === this.config.deviceId
          && evidence.tunnel_instance_id === tunnelInstanceId && evidence.certificate_thumbprint_sha256 === this.credential.certificateThumbprintSha256
          && evidence.authenticated_ike_identity === this.credential.ikeIdentity, 'IKE_ADMISSION_BINDING_REJECTED', 'The gateway did not authenticate this exact certificate and connection attempt.');
        proven = true; break;
      } catch (error) { if (!['HTTP_400', 'HTTP_404', 'HTTP_409'].includes(error.code)) throw error; await this.sleep(250); }
    }
    requireCondition(proven, 'IKE_ADMISSION_UNPROVEN', 'The gateway did not return fresh exact IKE admission evidence.');
    await this.requireNoStopRequest();
    await this.nativeOperation(async () => {
      await this.requireNoStopRequest();
      this.activePlan = { ...plan, deferApplicationAccess: false, expiresAt: this.plan(gateway, applications, this.config.leaseSeconds * 1000).expiresAt };
      await this.rawPlatform.refresh(this.activePlan);
      await this.requireNoStopRequest(); await this.saveSession('connected');
    });
    this.event({ phase: 'connected', applicationId, gatewayId: gateway.id, tunnelInstanceId, launchUri: selected.launchUri });
    return { applicationId, gatewayId: gateway.id, tunnelInstanceId };
  }
  async saveSession(phase, { nativeReady = phase === 'connected' } = {}) {
    await writePrivateJson(this.path('session.json'), { phase, nativeReady, ownerPid: process.pid, deviceId: this.config.deviceId, plan: this.activePlan });
  }
  async requireNoStopRequest() {
    try { await readFile(this.path('stop-request')); throw new ClientError('CLIENT_CANCELLED', 'A disconnect was requested; application access stays closed.'); }
    catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  async connect(applicationId, { signal, ...loginOptions } = {}) {
    this.assertAcceptanceLane(); requireCondition(UUID.test(applicationId), 'APPLICATION_INVALID', 'An application UUID is required.');
    requireCondition(this.credential && this.credential.status !== 'revoked' && Date.parse(this.credential.notAfter) > this.clock(), 'DEVICE_NOT_ENROLLED', 'A current enrolled device certificate is required.');
    await unlink(this.path('stop-request')).catch((error) => { if (error.code !== 'ENOENT') throw error; });
    const baseline = this.plan(); await this.platform.protect(baseline); await this.posture(baseline); await this.login({ ...loginOptions, signal });
    const attempted = new Set(); let lastError;
    try {
      while (!signal?.aborted && attempted.size < this.config.gateways.length) {
        const discovery = jsonBody(await this.request('tunnel/endpoints', { authenticated: true }));
        requireCondition(discovery.device_id === this.config.deviceId && Array.isArray(discovery.items), 'GATEWAY_DISCOVERY_REJECTED', 'Gateway discovery is not device-bound.');
        const available = discovery.items.map((endpoint) => ({ endpoint, configured: this.config.gateways.find((entry) => entry.id === endpoint.gateway_id) }))
          .filter(({ endpoint, configured }) => configured && !attempted.has(configured.id) && endpoint.protocol === 'ikev2'
            && endpoint.port === configured.port && [configured.address, configured.remoteIdentity].includes(endpoint.host)
            && endpoint.security_profiles?.includes('ikev2-classical-p384-aes256gcm-sha384-v1') && Date.parse(endpoint.lease_expires_at) > this.clock());
        requireCondition(available.length > 0, 'NO_HEALTHY_GATEWAY', 'No commissioned gateway has a current accepting lease.');
        const gateway = available[0].configured; attempted.add(gateway.id);
        try {
          await this.establish(applicationId, gateway);
          let lastPosture = this.clock();
          while (!signal?.aborted) {
            try { await readFile(this.path('stop-request')); return; } catch (error) { if (error.code !== 'ENOENT') throw error; }
            const state = await this.platform.status(this.activePlan);
            requireCondition(state.connected && state.enforced && state.protectedDns, 'NATIVE_STATE_LOST', 'Native tunnel protection was lost.');
            const selected = validateCatalog(jsonBody(await this.request('client/applications', { authenticated: true })), applicationId);
            const prior = this.activePlan.applications[0];
            requireCondition(selected.vip === prior.address && selected.port === prior.port && selected.protocol === prior.protocol,
              'APPLICATION_CHANGED', 'Application endpoints changed; reconnect with a fresh assertion.');
            if (this.clock() - lastPosture >= 60000) { await this.posture(this.activePlan, state); lastPosture = this.clock(); }
            const next = { ...this.activePlan, expiresAt: this.plan(gateway, this.activePlan.applications, this.config.leaseSeconds * 1000).expiresAt };
            await this.nativeOperation(async () => {
              await this.requireNoStopRequest(); await this.rawPlatform.refresh(next);
              await this.requireNoStopRequest(); this.activePlan = next; await this.saveSession('connected');
            });
            await this.sleep(this.config.monitorIntervalMs);
          }
          return;
        } catch (error) {
          lastError = error; await this.platform.disconnect(this.activePlan ?? baseline); this.activePlan = null;
          if (!['NATIVE_STATE_LOST', 'HTTP_TRANSPORT_FAILED', 'HTTP_TIMEOUT', 'HTTP_503', 'IKE_ADMISSION_UNPROVEN'].includes(error.code)) throw error;
          this.event({ phase: 'recovering-protected', gatewayId: gateway.id, code: error.code });
        }
      }
      if (lastError && !signal?.aborted) throw lastError;
    } finally { try { await this.disconnect(); } finally { await this.logout(); } }
  }
  async logout() {
    if (!this.session) return;
    try { await this.request('auth/logout', { method: 'POST', authenticated: true, expected: [200, 204] }); }
    catch {} finally { this.session = null; }
  }
  async disconnect() {
    await writePrivateJson(this.path('stop-request'), { requestedAt: new Date(this.clock()).toISOString() });
    let plan = this.activePlan;
    if (!plan) { try { plan = parseJson(await readProtected(this.path('session.json'), { secret: true })).plan; } catch (error) { if (error.code !== 'ENOENT') throw error; } }
    let result;
    const recordClosed = async () => {
      this.activePlan = null;
      await writePrivateJson(this.path('session.json'), { phase: 'protected', ownerPid: null, deviceId: this.config.deviceId, plan: null });
    };
    try { result = await this.nativeOperation(async () => {
      const closed = await this.rawPlatform.disconnect(plan ?? this.plan()); await recordClosed(); return closed;
    }); }
    catch (error) {
      if (!['NATIVE_OWNER_DEAD', 'NATIVE_OWNER_UNVERIFIED', 'NATIVE_TRANSITION_BUSY'].includes(error.code)) throw error;
      result = typeof this.rawPlatform.emergencyClose === 'function' ? await this.rawPlatform.emergencyClose()
        : await this.rawPlatform.disconnect(plan ?? this.plan());
      result = { ...result, nativeTransitionRecoveryRequired: true };
      await recordClosed();
    }
    return result;
  }
  async revoke(reason = 'operator_revocation') {
    requireCondition(/^[A-Za-z0-9][A-Za-z0-9._:-]{2,63}$/u.test(reason), 'REASON_INVALID', 'Use an approved revocation reason code.');
    await this.disconnect(); requireCondition(this.credential, 'DEVICE_NOT_ENROLLED', 'No device credential is enrolled.');
    await this.request('device-certificates/revoke', { origin: this.config.enrollmentOrigin, expected: [204], body: {
      device_id: this.config.deviceId, certificate_thumbprint_sha256: this.credential.certificateThumbprintSha256, reason } });
    this.credential = { ...this.credential, status: 'revoked', revokedAt: new Date(this.clock()).toISOString() };
    await writePrivateJson(this.path('credential.json'), this.credential); await this.logout();
    return { revoked: true, deviceId: this.config.deviceId };
  }
  async status() {
    let session; try { session = parseJson(await readProtected(this.path('session.json'), { secret: true })); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    if (session?.plan) return { phase: session.phase, ...await this.platform.status(session.plan), expiresAt: session.plan.expiresAt };
    return { phase: 'protected', enrolled: Boolean(this.credential && this.credential.status !== 'revoked'), credentialStatus: this.credential?.status ?? null, native: await this.platform.inspect() };
  }
  async recover() {
    const recoveryLock = this.path('recovery.lock');
    try { await mkdir(recoveryLock, { mode: 0o700 }); }
    catch (error) { if (error.code === 'EEXIST') throw new ClientError('CLIENT_BUSY', 'Another recovery owns this client.'); throw error; }
    try {
      let operation;
      try { operation = parseJson(await readProtected(this.path('operation.json'), { secret: true })); }
      catch (error) { if (error.code === 'ENOENT') throw new ClientError('CLIENT_LOCK_UNVERIFIED', 'No trustworthy lock owner record exists; retain containment and investigate through the operator recovery procedure.'); throw error; }
      requireCondition(Number.isSafeInteger(operation.ownerPid) && operation.ownerPid > 1, 'CLIENT_LOCK_UNVERIFIED', 'The recorded lock owner is invalid.');
      try { process.kill(operation.ownerPid, 0); throw new ClientError('CLIENT_OWNER_ALIVE', 'The client owner is still running; disconnect it normally before recovery.'); }
      catch (error) { if (error.code !== 'ESRCH') throw error; }
      this.recovering = true;
      try { await this.nativeTransition.recoverDeadOwner(); }
      catch (error) { if (error.code !== 'NATIVE_OWNER_ALIVE') throw error; }
      const result = await this.disconnect();
      const current = parseJson(await readProtected(this.path('operation.json'), { secret: true }));
      requireCondition(canonicalJson(current) === canonicalJson(operation), 'CLIENT_OWNER_CHANGED', 'Client ownership changed during recovery; retain its lock.');
      // Retire old metadata before releasing the session lock, so a new owner
      // cannot have its metadata removed by an older recovery.
      await unlink(this.path('operation.json')); await rmdir(this.path('session.lock'));
      return { ...result, recovered: true, ownerPid: operation.ownerPid };
    } finally { this.recovering = false; await rmdir(recoveryLock); }
  }
  async watch({ signal } = {}) {
    this.assertAcceptanceLane();
    const readState = async (name) => {
      try { return parseJson(await readProtected(this.path(name), { secret: true })); }
      catch (error) { if (error.code !== 'ENOENT') throw error; return null; }
    };
    const alive = (pid) => {
      if (!Number.isSafeInteger(pid) || pid <= 1) return false;
      try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; }
    };
    while (!signal?.aborted) {
      try {
        // Read the owner and lease only after acquiring the native lock. The
        // foreground owner publishes native changes and session state under
        // this same lock, so an old snapshot cannot close a fresh failover.
        await this.nativeOperation(async () => {
          const session = await readState('session.json'); const operation = await readState('operation.json');
          if (alive(operation?.ownerPid) && Date.parse(operation.expiresAt) > this.clock() && !session?.plan) return;
          if (!alive(session?.ownerPid) || !['connected', 'connecting'].includes(session?.phase)
              || !Number.isFinite(Date.parse(session.plan?.expiresAt)) || Date.parse(session.plan.expiresAt) <= this.clock()) {
            await this.rawPlatform.disconnect(session?.plan ?? this.plan()); return;
          }
          if (session.phase !== 'connected' && session.nativeReady !== true) return;
          try {
            const observed = await this.rawPlatform.status(session.plan);
            requireCondition(observed.connected && observed.enforced && observed.protectedDns, 'NATIVE_STATE_LOST', 'Native tunnel containment drifted.');
          } catch {
            const current = await readState('session.json');
            if (canonicalJson(current) !== canonicalJson(session)) return;
            await this.rawPlatform.disconnect(session.plan);
          }
        });
      } catch (error) {
        if (error.code === 'CLIENT_BUSY') { await this.sleep(250); continue; }
        if (error.code === 'NATIVE_TRANSITION_BUSY') {
          let latest; let pending; let readable = true;
          try { latest = await readState('session.json'); pending = await readState('operation.json'); }
          catch { readable = false; }
          // A live but stalled transition cannot indefinitely defer expiry.
          // Use only the latest lease for emergency closure, never a cached one.
          if (readable && ((!latest?.plan && alive(pending?.ownerPid) && Date.parse(pending.expiresAt) > this.clock())
              || (latest?.plan && alive(latest.ownerPid) && Number.isFinite(Date.parse(latest.plan.expiresAt))
              && Date.parse(latest.plan.expiresAt) > this.clock()))) { await this.sleep(250); continue; }
        }
        // A dead/unverifiable transition or unreadable state cannot leave Mac
        // permits waiting indefinitely for a successful watchdog restart.
        await writePrivateJson(this.path('stop-request'), { requestedAt: new Date(this.clock()).toISOString(), reason: 'watchdog_native_failure' });
        if (typeof this.rawPlatform.emergencyClose === 'function') await this.rawPlatform.emergencyClose();
        else await this.rawPlatform.disconnect(this.plan());
        throw error;
      }
      await this.sleep(1000);
    }
  }
}
