import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildGatewayRuntimeAck } from '../platform/hexshield/internal/control-plane/gateway-deployment.js';
import { authenticateSnapshotReader, validateSnapshotRequest } from '../platform/hexshield/internal/integrations/secure-transmission/auth.js';
import { createSnapshotSigner, payloadDigestSha256 } from '../platform/hexshield/internal/integrations/secure-transmission/signing.js';
import { buildSecureTransmissionSnapshot } from '../platform/hexshield/internal/integrations/secure-transmission/snapshot.js';
import { IntegrationHttpSnapshotPollClient } from '../platform/vpn/server/src/domain/integration-polling-worker.ts';

export const now = '2026-08-09T12:00:00.000Z';
export const nowMs = Date.parse(now);
export const id = '77777777-7777-4777-8777-777777777777';
export const domain = 'erp.prod.corp.internal';
const gateway = 'gateway-a';
const vip = '10.80.0.20';
const secret = domain + '/gateway-server';
const certId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
const scope = { sites: ['dc1'], environments: ['prod'], tenants: ['finance'], applicationIds: [id], zones: [] };
const clock = () => new Date(nowMs);
const randomToken = () => randomBytes(32).toString('hex');
const kinds = ['listeners', 'routes', 'clusters', 'endpoints'];
const endpoint = (source) => 'https://' + source + '.example.test/api/v1/integrations/secure-transmission/snapshot';

export function managerFixture() {
  const run = spawnSync(process.env.GO || 'go', [
    '-C', 'platform/hexdns/services/manager-api', 'test', '-count=1', '-run', '^TestERPProviderInterop$', '-v', './internal/api',
  ], { encoding: 'utf8', timeout: 180000, env: { ...process.env, TMPDIR: realpathSync(tmpdir()), ST_ERP_INTEROP: '1' } });
  assert.equal(run.status, 0, 'Run TestERPProviderInterop with the pinned Go toolchain and a private TMPDIR');
  const bundle = run.stdout.match(/^ERP_PUBLIC_FIXTURE:(\S+)$/m);
  assert.ok(bundle);
  return JSON.parse(Buffer.from(bundle[1], 'base64').toString());
}

async function poll(source, provider, pins, fetch) {
  const client = new IntegrationHttpSnapshotPollClient({
    clock: () => nowMs, fetch,
    endpoints: [{
      source, schemaVersion: source === 'hexdns' ? 1 : 2, snapshotUrl: endpoint(source),
      allowedSigningKeyIds: [provider.keyId], signingPublicKeys: { [provider.keyId]: provider.publicKey },
      requireCryptographicSignature: true, bearerToken: provider.token ?? randomToken(), ...pins,
    }],
  });
  const snapshot = await client.fetchSnapshot({ source, afterGeneration: 0 });
  return { ...snapshot, updatedAt: now };
}

export function readDns(provider, name, pins = {}) {
  return poll('hexdns', provider, { bootstrapPayloadDigestSha256: provider.anchors[name], ...pins }, async (url, request) => {
    assert.equal(url, endpoint('hexdns') + '?after_generation=0&schema_version=1');
    assert.equal(request.headers['x-secure-transmission-source'], 'hexdns');
    const wire = provider.responses[name];
    return new Response(Buffer.from(wire.body, 'base64'), { status: wire.status, headers: wire.headers });
  });
}

export function shieldFixture() {
  const keys = generateKeyPairSync('ed25519');
  const publicKey = keys.publicKey.export({ type: 'spki', format: 'pem' });
  const keyId = 'erp-fixture-signing';
  const dir = mkdtempSync(join(realpathSync(tmpdir()), 'erp-'));
  try {
    const pub = join(dir, 'snapshot.pub');
    const key = join(dir, 'snapshot.key');
    writeFileSync(pub, publicKey, { mode: 0o600 });
    writeFileSync(key, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    const signer = createSnapshotSigner({
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_ENABLED: 'true',
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_KEY_ID: keyId,
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PRIVATE_KEY_FILE: key,
      HEXSHIELD_SECURE_TRANSMISSION_SNAPSHOT_SIGNING_PUBLIC_KEY_FILE: pub,
    });
    return { signer, keyId, publicKey, token: randomToken(), fingerprint: randomToken() };
  } finally {
    rmSync(dir, { recursive: true });
  }
}

export function rowsForErp() {
  const identity = { application_id: id, generation: 1, application_domain: domain, gateway_cluster: gateway };
  const ack = buildGatewayRuntimeAck({
    ...identity, xds: { snapshot_version: 'xds-v1' }, sds: { gateway_secret_name: secret, gateway_secret_version: 'sds-v1' },
  }, {
    xdsState: { resources: Object.fromEntries(kinds.map(kind => [kind, { last_ack_version: 'xds-v1' }])) },
    sdsState: { secrets: { [secret]: { last_ack_version: 'sds-v1' } } },
  });
  function event(type, status, evidence = {}) {
    return { application_id: id, generation: 1, id: type, event_type: type, status,
      correlation_id: 'erp-activation', created_at: now, evidence };
  }
  function resource(plane, resource_name) {
    const version = plane + '-v1';
    return { plane, resource_name, node_id: gateway, desired_generation: 1, desired_version: version,
      delivered_version: version, ack_version: version, last_known_good_version: version,
      nack_version: null, nack_code: null, updated_at: now };
  }
  return {
    secure_transmission_provider_state: [{ source_generation: 9 }],
    applications: [{ id, current_generation: 1, domain, name: 'ERP', status: 'ACTIVE', site: 'dc1', environment: 'prod',
      tenant: 'finance', gateway_cluster: gateway, backend_id: '88888888-8888-4888-8888-888888888888',
      backend_url: 'https://10.80.1.20:8443/', backend_host: '10.80.1.20', backend_port: 8443, backend_scheme: 'https',
      backend_identity: 'erp-backend.prod.corp.internal', backend_transport_mode: 'MTLS',
      last_backend_health_status: 'PASS', last_backend_health_at: now, last_probe_status: 'PASS', last_probe_at: now }],
    certificate_versions: [{ id: certId, application_id: id, application_generation: 1, status: 'DEPLOYED',
      not_before: '2026-08-01T00:00:00Z', not_after: '2026-09-01T00:00:00Z', fingerprint: Array(32).fill('AB').join(':'),
      profile_id: 'gateway-server', trust_bundle_version: 'site-pki-v3' }],
    application_activation_events: [
      event('hexdns_application_record_request', 'DNS_PENDING', { request: { values: [vip] } }),
      event('hexdns_application_record_observation', 'DNS_OBSERVED'),
      event('gateway_runtime_ack', ack.status, ack),
      event('gateway_certificate_sds_ack', ack.status, { ...identity, gateway_secret_name: secret, certificate_id: certId,
        sds_ack_version: 'sds-v1', xds_acknowledged: true, sds_acknowledged: true }),
      event('independent_probe', 'EXTERNAL_PROBE_PASSED', { gateway_certificate: { fingerprint256: Array(32).fill('AB').join(':') } }),
      event('application_activation', 'ACTIVE'),
      event('backend_health_check', 'PASS'),
    ],
    xds_sds_resource_state: [...kinds.map(kind => resource('xds', kind)), resource('sds', secret)],
    secure_transmission_application_tombstones: [],
  };
}

export function readShield(provider, rows = rowsForErp(), pins = {}) {
  const pool = {
    async connect() { return this; },
    release() {},
    async query(sql, args) {
      if (sql.includes('FROM secure_transmission_snapshot_readers')) return { rows: [{
        reader_id: 'erp-reader', token_sha256: createHash('sha256').update(provider.token).digest('hex'),
        client_certificate_sha256: provider.fingerprint, scopes: ['secure-transmission:snapshot:read'],
        allowed_sites: scope.sites, allowed_environments: scope.environments, allowed_application_ids: scope.applicationIds,
        allowed_tenants: scope.tenants, expires_at: '2026-09-01T00:00:00Z',
      }] };
      if (/^(BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY|COMMIT|ROLLBACK|UPDATE secure_transmission_snapshot_readers|INSERT INTO audit_events)/.test(sql)) return { rows: [] };
      const table = /FROM (\w+)/.exec(sql)?.[1];
      if (!Object.hasOwn(rows, table)) throw new Error('Unexpected provider query');
      if (table === 'applications') assert.deepEqual(args, [scope.sites, scope.environments, scope.applicationIds, scope.tenants]);
      return { rows: rows[table] };
    },
  };
  return poll('hexshield', provider, { expectedProjectionScopeSha256: payloadDigestSha256(scope), ...pins }, async (url, init) => {
    const request = { ...init, socket: { encrypted: true, authorized: true,
      getPeerCertificate: () => ({ fingerprint256: provider.fingerprint }) } };
    const target = new URL(url);
    assert.equal(validateSnapshotRequest(request, target, {}).body.code, 'SCHEMA_VERSION_PENDING_APPROVAL');
    const query = validateSnapshotRequest(request, target, { HEXSHIELD_SECURE_TRANSMISSION_V2_SECURITY_APPROVED: 'true' });
    assert.equal(query.ok, true);
    const auth = await authenticateSnapshotReader(pool, request, {}, { now: clock });
    assert.equal(auth.ok, true);
    const result = await buildSecureTransmissionSnapshot(pool, {
      ...query, reader: auth.reader, signer: provider.signer, now: clock,
    });
    return new Response(result.encoded ?? JSON.stringify(result.body), {
      status: result.statusCode, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
    });
  });
}
