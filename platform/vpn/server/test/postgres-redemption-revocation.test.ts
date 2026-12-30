import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import type { PoolClient } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPool, type DatabasePool } from '../src/db.js';
import { runMigrations } from '../src/migrations.js';
import { PostgresStore } from '../src/store/postgres.js';
import type { RedeemTunnelAssertionAndCreateSessionInput } from '../src/store/types.js';

const databaseUrl = process.env.TEST_DATABASE_URL;

interface RedemptionFixture {
  assertionExpiresAt: string;
  assertionId: string;
  authSessionId: string;
  deviceId: string;
  gatewayId: string;
  gatewayTokenId: string;
  identityId: string;
  input: RedeemTunnelAssertionAndCreateSessionInput;
}

interface RevocationCase {
  execute: (client: PoolClient, fixture: RedemptionFixture) => Promise<unknown>;
  label: string;
  reason: string;
}

const revocationCases: readonly RevocationCase[] = [
  {
    execute: (client, fixture) => client.query(
      "UPDATE identities SET status='disabled',version=version+1,updated_at=clock_timestamp() WHERE id=$1",
      [fixture.identityId],
    ),
    label: 'identity disable',
    reason: 'identity_security_state_changed',
  },
  {
    execute: (client, fixture) => client.query(
      'UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1',
      [fixture.authSessionId],
    ),
    label: 'authentication-session revocation',
    reason: 'user_session_revoked',
  },
  {
    execute: (client, fixture) => client.query(
      "UPDATE devices SET status='quarantined',version=version+1,updated_at=clock_timestamp() WHERE id=$1",
      [fixture.deviceId],
    ),
    label: 'device quarantine',
    reason: 'device_security_state_changed',
  },
  {
    execute: (client, fixture) => client.query(
      `UPDATE device_tunnel_credentials
       SET status='revoked',revoked_at=clock_timestamp(),
           version=version+1,updated_at=clock_timestamp()
       WHERE device_id=$1`,
      [fixture.deviceId],
    ),
    label: 'device-credential revocation',
    reason: 'device_credential_changed',
  },
  {
    execute: (client, fixture) => {
      if (!pool) throw new Error('PostgreSQL test pool is not initialized');
      return new PostgresStore(pool, client).revokeServiceToken(fixture.gatewayTokenId);
    },
    label: 'gateway service-token revocation',
    reason: 'gateway_credential_revoked',
  },
];

let pool: DatabasePool | undefined;
let store: PostgresStore | undefined;

async function createFixture(assertionLifetimeMs = 120_000): Promise<RedemptionFixture> {
  if (!store) throw new Error('PostgreSQL test store is not initialized');
  const now = new Date();
  const gatewayId = `gateway-revocation-race-${randomUUID()}`;
  const application = await store.createApplication({
    name: `Revocation Race Application ${randomUUID()}`,
    fqdn: `revocation-race-${randomUUID()}.integration.test`,
    business_owner: 'Integration',
    technical_owner: 'Integration',
    criticality: 'medium',
    status: 'published',
    vip_address: '10.80.0.42',
    listener_protocol: 'tcp',
    listener_port: 443,
    backends: [{ name: 'revocation-a', host: '10.81.0.42', port: 8443, protocol: 'https' }],
    tls_mode: 'reencrypt',
    certificate_profile: 'server_tls',
    logging_profile: 'full',
    metadata: {},
  });
  const identity = await store.createIdentity({
    username: `revocation.race.${randomUUID()}`,
    display_name: 'Redemption Revocation Race',
    kind: 'user',
    status: 'active',
    groups: ['Integration'],
    roles: [],
    attributes: {},
  });
  const device = await store.createDevice({
    external_id: `device-${randomUUID()}`,
    hostname: 'revocation-race.integration.test',
    serial_number: `SERIAL-${randomUUID()}`,
    owner_identity_id: identity.id,
    device_group: 'Integration',
    certificate_serial: randomBytes(8).toString('hex'),
    certificate_status: 'valid',
    certificate_not_before: new Date(now.getTime() - 60_000).toISOString(),
    certificate_not_after: new Date(now.getTime() + 86_400_000).toISOString(),
    certificate_revoked_at: null,
    posture_state: 'compliant',
    status: 'active',
    attributes: {},
    last_seen_at: now.toISOString(),
  });
  const certificateThumbprint = randomBytes(32).toString('hex');
  await store.upsertDeviceTunnelCredential(device.id, {
    certificate_thumbprint_sha256: certificateThumbprint,
    public_key_spki_sha256: null,
    status: 'active',
    not_before: new Date(now.getTime() - 60_000).toISOString(),
    not_after: new Date(now.getTime() + 86_400_000).toISOString(),
    revoked_at: null,
  });
  const authSession = await store.createSession({
    identity_id: identity.id,
    auth_epoch: 1,
    token_hash: createHash('sha256').update(randomUUID()).digest('hex'),
    roles: [],
    authentication_methods: ['pwd', 'totp'],
    authenticated_at: now.toISOString(),
    mfa_authenticated_at: now.toISOString(),
    expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
    created_ip: '127.0.0.1',
    user_agent: 'postgres-redemption-revocation-test',
  });
  if (!authSession) throw new Error('Failed to create the fixture authentication session');
  const gatewayToken = await store.createServiceToken({
    name: `gateway-revocation-race-${randomUUID()}`,
    token_hash: createHash('sha256').update(randomUUID()).digest('hex'),
    roles: [],
    permissions: ['tunnel:redeem', 'tunnel:heartbeat'],
    gateway_id: gatewayId,
    mtls_certificate_thumbprint_sha256: randomBytes(32).toString('hex'),
    expires_at: new Date(now.getTime() + 86_400_000).toISOString(),
    created_by: identity.id,
  });
  const activated = await store.auditedMutation({
    actor_type: 'system',
    actor_id: 'postgres-redemption-revocation-test',
    action: 'revocation-race.gateway.initial_activate',
    resource_type: 'tunnel_gateway',
    resource_id: gatewayId,
    result: 'success',
  }, 'revocation-race-audit-key-at-least-32-bytes', (transaction) => (
    transaction.setGatewayDesiredState(gatewayId, 'active', 0)
  ));
  if (!activated || activated.desired_state !== 'active') {
    throw new Error('Failed to activate the fixture gateway');
  }
  await store.heartbeatGatewayRuntime({
    gateway_id: gatewayId,
    service_token_id: gatewayToken.id,
    reported_state: 'ready',
    reported_accepting_new_sessions: true,
    active_sessions: 0,
    maximum_sessions: 32,
    policy_generation: 1,
    policy_epoch: 1,
    firewall_generation: 1,
    lease_ttl_seconds: 120,
  });
  const assertionId = randomUUID();
  const tunnelInstanceId = randomUUID();
  const tokenSha256 = createHash('sha256').update(randomUUID()).digest('hex');
  const assertionExpiresAt = new Date(now.getTime() + assertionLifetimeMs).toISOString();
  const assertion = await store.createTunnelAssertionRecord({
    id: assertionId,
    identity_id: identity.id,
    user_auth_epoch: 1,
    auth_session_id: authSession.id,
    device_id: device.id,
    application_id: application.id,
    certificate_thumbprint_sha256: certificateThumbprint,
    tunnel_instance_id: tunnelInstanceId,
    gateway_id: gatewayId,
    client_nonce_sha256: randomBytes(32).toString('base64url'),
    authentication_methods: ['pwd', 'totp'],
    mfa_authenticated_at: now.toISOString(),
    policy_generation: 1,
    source_zone: 'managed_clients',
    token_sha256: tokenSha256,
    issued_at: now.toISOString(),
    not_before: now.toISOString(),
    expires_at: assertionExpiresAt,
  });
  if (!assertion) throw new Error('Failed to create the fixture tunnel assertion');
  const tunnelIpEntropy = randomBytes(2);
  const tunnelIp = `10.92.${tunnelIpEntropy[0]!}.${1 + (tunnelIpEntropy[1]! % 254)}`;
  return {
    assertionExpiresAt,
    assertionId,
    authSessionId: authSession.id,
    deviceId: device.id,
    gatewayId,
    gatewayTokenId: gatewayToken.id,
    identityId: identity.id,
    input: {
      assertion_id: assertionId,
      token_sha256: tokenSha256,
      gateway_id: gatewayId,
      gateway_service_token_id: gatewayToken.id,
      tunnel_instance_id: tunnelInstanceId,
      application_id: application.id,
      tunnel_ip: tunnelIp,
      authorization_expires_at: new Date(now.getTime() + 28_800_000).toISOString(),
      lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
    },
  };
}

async function backendPid(client: PoolClient): Promise<number> {
  return Number((await client.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);
}

async function waitForDatabaseLock(pid: number): Promise<void> {
  if (!pool) throw new Error('PostgreSQL test pool is not initialized');
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const result = await pool.query<{ waiting: boolean }>(
      `SELECT wait_event_type='Lock' AS waiting
       FROM pg_stat_activity
       WHERE pid=$1`,
      [pid],
    );
    if (result.rows[0]?.waiting === true) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`PostgreSQL backend ${pid} did not wait for the expected lock`);
}

async function assertNoRedemption(fixture: RedemptionFixture): Promise<void> {
  if (!pool) throw new Error('PostgreSQL test pool is not initialized');
  const result = await pool.query<{ redeemed_at: Date | null; session_count: number }>(
    `SELECT assertion.redeemed_at,
            (
              SELECT count(*)::integer
              FROM tunnel_sessions
              WHERE assertion_id=assertion.id
            ) AS session_count
     FROM tunnel_assertions AS assertion
     WHERE assertion.id=$1`,
    [fixture.assertionId],
  );
  expect(result.rows[0]).toMatchObject({
    redeemed_at: null,
    session_count: 0,
  });
}

async function redeemWhileRevocationIsUncommitted(
  fixture: RedemptionFixture,
  revocation: RevocationCase,
): Promise<void> {
  if (!pool) throw new Error('PostgreSQL test pool is not initialized');
  const revocationClient = await pool.connect();
  const redemptionClient = await pool.connect();
  let redemptionPromise: Promise<Awaited<ReturnType<PostgresStore['redeemTunnelAssertionAndCreateSession']>>> | undefined;
  try {
    await revocationClient.query('BEGIN');
    await revocation.execute(revocationClient, fixture);

    await redemptionClient.query('BEGIN');
    const redemptionPid = await backendPid(redemptionClient);
    const redemptionStore = new PostgresStore(pool, redemptionClient);
    redemptionPromise = redemptionStore.redeemTunnelAssertionAndCreateSession(fixture.input);
    await waitForDatabaseLock(redemptionPid);

    await revocationClient.query('COMMIT');
    expect(await redemptionPromise).toBeNull();
    await redemptionClient.query('COMMIT');
  } catch (error) {
    await revocationClient.query('ROLLBACK').catch(() => undefined);
    if (redemptionPromise) await redemptionPromise.catch(() => undefined);
    await redemptionClient.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    await revocationClient.query('ROLLBACK').catch(() => undefined);
    await redemptionClient.query('ROLLBACK').catch(() => undefined);
    revocationClient.release();
    redemptionClient.release();
  }
  await assertNoRedemption(fixture);
}

async function revokeWhileRedemptionIsUncommitted(
  fixture: RedemptionFixture,
  revocation: RevocationCase,
): Promise<void> {
  if (!pool || !store) throw new Error('PostgreSQL test store is not initialized');
  const redemptionClient = await pool.connect();
  const revocationClient = await pool.connect();
  let revocationPromise: Promise<unknown> | undefined;
  let sessionId: string | undefined;
  try {
    await redemptionClient.query('BEGIN');
    const redemptionStore = new PostgresStore(pool, redemptionClient);
    const session = await redemptionStore.redeemTunnelAssertionAndCreateSession(fixture.input);
    expect(session).toMatchObject({ status: 'active' });
    sessionId = session!.id;

    await revocationClient.query('BEGIN');
    const revocationPid = await backendPid(revocationClient);
    revocationPromise = revocation.execute(revocationClient, fixture);
    await waitForDatabaseLock(revocationPid);

    await redemptionClient.query('COMMIT');
    await revocationPromise;
    await revocationClient.query('COMMIT');
  } catch (error) {
    await redemptionClient.query('ROLLBACK').catch(() => undefined);
    if (revocationPromise) await revocationPromise.catch(() => undefined);
    await revocationClient.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    await redemptionClient.query('ROLLBACK').catch(() => undefined);
    await revocationClient.query('ROLLBACK').catch(() => undefined);
    redemptionClient.release();
    revocationClient.release();
  }
  expect(sessionId).toBeDefined();
  expect(await store.getTunnelSession(sessionId!)).toMatchObject({
    status: 'terminated',
    termination_reason: revocation.reason,
  });
}

beforeAll(async () => {
  if (!databaseUrl) return;
  pool = createPool({ connectionString: databaseUrl, max: 12, ssl: false });
  await runMigrations(pool, join(process.cwd(), 'migrations'));
  store = new PostgresStore(pool);
});

afterAll(async () => {
  await store?.close();
});

describe.skipIf(!databaseUrl)('PostgreSQL redemption and revocation linearization', () => {
  it.each(revocationCases)(
    'rejects stale-snapshot redemption when $label commits first',
    async (revocation) => {
      const fixture = await createFixture();
      await redeemWhileRevocationIsUncommitted(fixture, revocation);
    },
  );

  it.each(revocationCases)(
    'lets $label terminate the session when redemption commits first',
    async (revocation) => {
      const fixture = await createFixture();
      await revokeWhileRedemptionIsUncommitted(fixture, revocation);
    },
  );

  it('rechecks a concurrently consumed assertion after its row lock wait', async () => {
    if (!pool) throw new Error('PostgreSQL test pool is not initialized');
    const fixture = await createFixture();
    const assertionClient = await pool.connect();
    const redemptionClient = await pool.connect();
    let redemptionPromise: Promise<Awaited<ReturnType<PostgresStore['redeemTunnelAssertionAndCreateSession']>>> | undefined;
    try {
      await assertionClient.query('BEGIN');
      await assertionClient.query(
        'UPDATE tunnel_assertions SET redeemed_at=clock_timestamp() WHERE id=$1',
        [fixture.assertionId],
      );

      await redemptionClient.query('BEGIN');
      const redemptionPid = await backendPid(redemptionClient);
      redemptionPromise = new PostgresStore(
        pool,
        redemptionClient,
      ).redeemTunnelAssertionAndCreateSession(fixture.input);
      await waitForDatabaseLock(redemptionPid);

      await assertionClient.query('COMMIT');
      expect(await redemptionPromise).toBeNull();
      await redemptionClient.query('COMMIT');
    } catch (error) {
      await assertionClient.query('ROLLBACK').catch(() => undefined);
      if (redemptionPromise) await redemptionPromise.catch(() => undefined);
      await redemptionClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      await assertionClient.query('ROLLBACK').catch(() => undefined);
      await redemptionClient.query('ROLLBACK').catch(() => undefined);
      assertionClient.release();
      redemptionClient.release();
    }
    const sessions = await pool.query<{ session_count: number }>(
      'SELECT count(*)::integer AS session_count FROM tunnel_sessions WHERE assertion_id=$1',
      [fixture.assertionId],
    );
    expect(sessions.rows[0]?.session_count).toBe(0);
  });

  it('rechecks wall-clock assertion expiry after waiting for its row lock', async () => {
    if (!pool) throw new Error('PostgreSQL test pool is not initialized');
    const fixture = await createFixture(1_000);
    const assertionClient = await pool.connect();
    const redemptionClient = await pool.connect();
    let redemptionPromise: Promise<Awaited<ReturnType<PostgresStore['redeemTunnelAssertionAndCreateSession']>>> | undefined;
    try {
      await assertionClient.query('BEGIN');
      await assertionClient.query(
        'SELECT id FROM tunnel_assertions WHERE id=$1 FOR UPDATE',
        [fixture.assertionId],
      );

      await redemptionClient.query('BEGIN');
      const redemptionPid = await backendPid(redemptionClient);
      redemptionPromise = new PostgresStore(
        pool,
        redemptionClient,
      ).redeemTunnelAssertionAndCreateSession(fixture.input);
      await waitForDatabaseLock(redemptionPid);
      const remainingLifetime = Date.parse(fixture.assertionExpiresAt) - Date.now();
      if (remainingLifetime >= 0) {
        await new Promise((resolve) => setTimeout(resolve, remainingLifetime + 100));
      }

      await assertionClient.query('COMMIT');
      expect(await redemptionPromise).toBeNull();
      await redemptionClient.query('COMMIT');
    } catch (error) {
      await assertionClient.query('ROLLBACK').catch(() => undefined);
      if (redemptionPromise) await redemptionPromise.catch(() => undefined);
      await redemptionClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      await assertionClient.query('ROLLBACK').catch(() => undefined);
      await redemptionClient.query('ROLLBACK').catch(() => undefined);
      assertionClient.release();
      redemptionClient.release();
    }
    await assertNoRedemption(fixture);
  });
});
