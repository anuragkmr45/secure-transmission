import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { createPool, type DatabasePool } from '../src/db.js';
import {
  createGatewayPolicyEnvelope,
  verifyGatewayPolicyEnvelopeSignature,
} from '../src/domain/gateway-policy-snapshot.js';
import { runMigrations } from '../src/migrations.js';
import { PostgresStore } from '../src/store/postgres.js';
import type { GatewayPolicyTuple } from '../src/types.js';

const databaseUrl = process.env.TEST_DATABASE_URL;
const enabled = Boolean(databaseUrl) && process.env.RUN_CAPACITY_TEST === '1';
const minimumSessionCount = Number(process.env.CAPACITY_MINIMUM_SESSION_COUNT ?? '300');
const sessionCount = Number(process.env.CAPACITY_SESSION_COUNT ?? '300');
const candidateCount = sessionCount + 1;
const gatewayId = 'gateway-capacity-a';
const auditKey = 'capacity-audit-key-at-least-32-bytes';
let store: PostgresStore | undefined;

interface ProvisionedTunnel {
  assertionId: string;
  tokenSha256: string;
  tunnelInstanceId: string;
  tunnelIp: string;
}

function tunnelIp(index: number): string {
  const zeroBasedHost = index;
  const thirdOctet = 20 + Math.floor(zeroBasedHost / 254);
  const fourthOctet = (zeroBasedHost % 254) + 1;
  if (thirdOctet > 21) {
    throw new Error('The capacity fixture supports at most 508 sessions in 10.92.20.0/23');
  }
  return `10.92.${thirdOctet}.${fourthOctet}`;
}

async function inBatches<T>(
  values: readonly number[],
  batchSize: number,
  operation: (value: number) => Promise<T>,
): Promise<T[]> {
  const results: T[] = [];
  for (let offset = 0; offset < values.length; offset += batchSize) {
    results.push(...await Promise.all(values.slice(offset, offset + batchSize).map(operation)));
  }
  return results;
}

afterAll(async () => {
  await store?.close();
});

describe.skipIf(!enabled)('software control-plane capacity acceptance', () => {
  it('creates, redeems, heartbeats, and compiles exact policy for every session', async () => {
    if (!Number.isSafeInteger(minimumSessionCount) || minimumSessionCount < 200 || minimumSessionCount > 507) {
      throw new Error('CAPACITY_MINIMUM_SESSION_COUNT must be an integer between 200 and 507');
    }
    if (!Number.isSafeInteger(sessionCount) || sessionCount < minimumSessionCount || sessionCount > 507) {
      throw new Error('CAPACITY_SESSION_COUNT must be an integer between CAPACITY_MINIMUM_SESSION_COUNT and 507');
    }

    const pool: DatabasePool = createPool({
      connectionString: databaseUrl!,
      max: Math.min(64, sessionCount),
      ssl: false,
    });
    await runMigrations(pool, join(process.cwd(), 'migrations'));
    store = new PostgresStore(pool);

    const runId = randomUUID();
    const now = new Date();
    const application = await store.createApplication({
      name: `Capacity Application ${runId}`,
      fqdn: `capacity-${runId}.integration.test`,
      business_owner: 'Capacity',
      technical_owner: 'Capacity',
      criticality: 'medium',
      status: 'published',
      vip_address: '10.80.0.40',
      listener_protocol: 'tcp',
      listener_port: 443,
      backends: [{ name: 'capacity-a', host: '10.81.0.40', port: 8443, protocol: 'https' }],
      tls_mode: 'reencrypt',
      certificate_profile: 'server_tls',
      logging_profile: 'full',
      metadata: {},
    });
    const authorizationExpiresAt = new Date(now.getTime() + 28_800_000).toISOString();
    const leaseExpiresAt = new Date(now.getTime() + 180_000).toISOString();
    const gatewayToken = await store.createServiceToken({
      name: `capacity-gateway-${runId}`,
      token_hash: createHash('sha256').update(randomUUID()).digest('hex'),
      roles: [],
      permissions: [
        'tunnel:redeem',
        'tunnel:heartbeat',
        'tunnel:events',
        'tunnel:policy',
        'tunnel:terminate',
      ],
      gateway_id: gatewayId,
      mtls_certificate_thumbprint_sha256: 'cc'.repeat(32),
      expires_at: new Date(now.getTime() + 86_400_000).toISOString(),
      created_by: null,
    });
    expect(await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-capacity-test',
      action: 'capacity.gateway.initial_activate',
      resource_type: 'tunnel_gateway',
      resource_id: gatewayId,
      result: 'success',
    }, 'capacity-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(gatewayId, 'active', 0)
    ))).toMatchObject({ desired_state: 'active', control_version: 1 });
    await store.heartbeatGatewayRuntime({
      gateway_id: gatewayId,
      service_token_id: gatewayToken.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 0,
      maximum_sessions: sessionCount,
      policy_generation: 1,
      policy_epoch: 1,
      firewall_generation: 1,
      lease_ttl_seconds: 120,
    });

    const indexes = Array.from({ length: candidateCount }, (_, index) => index);
    const provisionStarted = performance.now();
    const provisioned = await inBatches(indexes, 32, async (index): Promise<ProvisionedTunnel> => {
      const identity = await store!.createIdentity({
        username: `capacity.${runId}.${index}`,
        display_name: `Capacity User ${index}`,
        kind: 'user',
        status: 'active',
        groups: ['Capacity'],
        roles: [],
        attributes: {},
      });
      const device = await store!.createDevice({
        external_id: `capacity-device-${runId}-${index}`,
        hostname: `capacity-${index}.test`,
        serial_number: `CAP-${runId}-${index}`,
        owner_identity_id: identity.id,
        device_group: 'Capacity',
        certificate_serial: `CERT-${runId}-${index}`,
        certificate_status: 'valid',
        certificate_not_before: new Date(now.getTime() - 60_000).toISOString(),
        certificate_not_after: new Date(now.getTime() + 86_400_000).toISOString(),
        certificate_revoked_at: null,
        posture_state: 'compliant',
        status: 'active',
        attributes: {},
        last_seen_at: now.toISOString(),
      });
      const thumbprint = createHash('sha256').update(`${runId}:${index}`).digest('hex');
      await store!.upsertDeviceTunnelCredential(device.id, {
        certificate_thumbprint_sha256: thumbprint,
        public_key_spki_sha256: null,
        status: 'active',
        not_before: new Date(now.getTime() - 60_000).toISOString(),
        not_after: new Date(now.getTime() + 86_400_000).toISOString(),
        revoked_at: null,
      });
      const authSession = await store!.createSession({
        identity_id: identity.id,
        auth_epoch: 1,
        token_hash: createHash('sha256').update(`${runId}:session:${index}`).digest('hex'),
        roles: [],
        authentication_methods: ['pwd', 'totp'],
        authenticated_at: now.toISOString(),
        mfa_authenticated_at: now.toISOString(),
        expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
        created_ip: '127.0.0.1',
        user_agent: 'capacity-acceptance',
      });
      if (!authSession) throw new Error(`Failed to create auth session ${index}`);

      const assertionId = randomUUID();
      const tunnelInstanceId = randomUUID();
      const tokenSha256 = createHash('sha256').update(`${runId}:assertion:${index}`).digest('hex');
      const assertion = await store!.createTunnelAssertionRecord({
        id: assertionId,
        identity_id: identity.id,
        user_auth_epoch: 1,
        auth_session_id: authSession.id,
        device_id: device.id,
        application_id: application.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        gateway_id: gatewayId,
        client_nonce_sha256: createHash('sha256').update(`${runId}:nonce:${index}`).digest('base64url'),
        authentication_methods: ['pwd', 'totp'],
        mfa_authenticated_at: now.toISOString(),
        policy_generation: 1,
        source_zone: 'managed_clients',
        token_sha256: tokenSha256,
        issued_at: now.toISOString(),
        not_before: now.toISOString(),
        expires_at: new Date(now.getTime() + 120_000).toISOString(),
      });
      if (!assertion) throw new Error(`Failed to create tunnel assertion ${index}`);
      return { assertionId, tokenSha256, tunnelInstanceId, tunnelIp: tunnelIp(index) };
    });
    const provisionMs = performance.now() - provisionStarted;

    const redeemStarted = performance.now();
    const sessions = await Promise.all(provisioned.map((item) => store!.auditedMutation({
      actor_type: 'service',
      actor_id: gatewayToken.id,
      action: 'capacity.tunnel.redeem',
      resource_type: 'tunnel_session',
      result: 'success',
    }, auditKey, (transaction) => transaction.redeemTunnelAssertionAndCreateSession({
      assertion_id: item.assertionId,
      token_sha256: item.tokenSha256,
      gateway_id: gatewayId,
      gateway_service_token_id: gatewayToken.id,
      tunnel_instance_id: item.tunnelInstanceId,
      application_id: application.id,
      tunnel_ip: item.tunnelIp,
      authorization_expires_at: authorizationExpiresAt,
      lease_expires_at: leaseExpiresAt,
    }))));
    const redeemMs = performance.now() - redeemStarted;
    const activeSessions = sessions.filter((session) => session !== null);
    expect(sessions).toHaveLength(candidateCount);
    expect(activeSessions).toHaveLength(sessionCount);
    expect(sessions.filter((session) => session === null)).toHaveLength(1);
    expect(activeSessions.every((session) => session.status === 'active')).toBe(true);
    expect(new Set(activeSessions.map((session) => session.tunnel_ip)).size).toBe(sessionCount);

    await store.heartbeatGatewayRuntime({
      gateway_id: gatewayId,
      service_token_id: gatewayToken.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: false,
      active_sessions: sessionCount,
      maximum_sessions: sessionCount,
      policy_generation: 1,
      policy_epoch: 1,
      firewall_generation: 1,
      lease_ttl_seconds: 120,
    });
    const heartbeatStarted = performance.now();
    const heartbeats = await Promise.all(activeSessions.map((session) => store!.heartbeatTunnelSession(
      session.id,
      gatewayId,
      gatewayToken.id,
      new Date(Date.now() + 180_000).toISOString(),
    )));
    const heartbeatMs = performance.now() - heartbeatStarted;
    expect(heartbeats.every((session) => session?.status === 'active')).toBe(true);

    const material = await store.getGatewayPolicyMaterial(gatewayId);
    expect(material.sessions).toHaveLength(sessionCount);

    const tuples: GatewayPolicyTuple[] = activeSessions.map((session) => ({
      sourceIp: session.tunnel_ip,
      destinationIp: '10.250.0.10',
      protocol: 'tcp',
      destinationPort: 443,
    }));
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const compileStarted = performance.now();
    const signed = createGatewayPolicyEnvelope({
      gatewayId,
      generation: await store.nextGatewayPolicyGeneration(),
      policyEpoch: await store.getGatewayPolicyEpoch(),
      issuedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 300_000).toISOString(),
      tuples,
      keyId: 'capacity-firewall-key',
      privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
    const signMs = performance.now() - compileStarted;
    expect(signed.tuples).toHaveLength(sessionCount);
    expect(verifyGatewayPolicyEnvelopeSignature(
      signed.envelope,
      publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    )).toBe(true);

    console.info(JSON.stringify({
      kind: 'secure-transmission.software-capacity-result.v1',
      sessions: sessionCount,
      rejectedAtCapacity: candidateCount - activeSessions.length,
      provisionMs: Math.round(provisionMs),
      redeemMs: Math.round(redeemMs),
      redeemPerSecond: Number((sessionCount * 1_000 / redeemMs).toFixed(2)),
      heartbeatMs: Math.round(heartbeatMs),
      heartbeatPerSecond: Number((sessionCount * 1_000 / heartbeatMs).toFixed(2)),
      policySignMs: Math.round(signMs),
      note: 'Software control-plane evidence only; this is not an IPsec/XFRM, packet-throughput, N+1, or hardware acceptance result.',
    }));
  }, 180_000);
});
