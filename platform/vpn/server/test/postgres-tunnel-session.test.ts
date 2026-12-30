import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import Fastify from 'fastify';
import { AuditService } from '../src/audit/service.js';
import { DomainError } from '../src/errors.js';
import type { AuthGuard } from '../src/http/auth-guard.js';
import { registerRegistryRoutes } from '../src/routes/registry.js';
import type { Principal } from '../src/types.js';
import { afterAll, describe, expect, it } from 'vitest';
import { createPool, type DatabasePool } from '../src/db.js';
import {
  createGatewayPolicyEnvelope,
  gatewayPolicyTupleDigest,
} from '../src/domain/gateway-policy-snapshot.js';
import { runMigrations } from '../src/migrations.js';
import { PostgresStore } from '../src/store/postgres.js';

const databaseUrl = process.env.TEST_DATABASE_URL;
let pool: DatabasePool | undefined;
let store: PostgresStore | undefined;

afterAll(async () => {
  await store?.close();
});

describe.skipIf(!databaseUrl)('PostgreSQL authoritative tunnel sessions', () => {
  it.each(['device_security_state_changed', 'deployment_binding_changed'])(
    'redeems once, binds gateway/IP, and emits revocation on %s', async (reason) => {
    pool ??= createPool({ connectionString: databaseUrl!, max: 4, ssl: false });
    await runMigrations(pool, join(process.cwd(), 'migrations'));
    store = new PostgresStore(pool);

    const now = new Date();
    const gatewayId = `gateway-integration-${randomUUID()}`;
    const tunnelIpEntropy = randomBytes(2);
    const tunnelIp = `10.90.${100 + (tunnelIpEntropy[0]! % 100)}.${1 + (tunnelIpEntropy[1]! % 254)}`;
    const legacyApplicationId = randomUUID();
    await pool.query(
      `INSERT INTO applications(
        id,name,fqdn,business_owner,technical_owner,criticality,status,vip_address,
        backends,tls_mode,certificate_profile,logging_profile,metadata
      ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
      [
        legacyApplicationId,
        'Legacy listener default',
        `legacy-${legacyApplicationId}.integration.test`,
        'Integration',
        'Integration',
        'medium',
        'draft',
        '10.80.0.30',
        JSON.stringify([{ name: 'legacy-a', host: '10.81.0.30', port: 8080, protocol: 'http' }]),
        'edge_tls',
        'server_tls',
        'full',
        {},
      ],
    );
    const legacyApplication = await store.getApplication(legacyApplicationId);
    expect(legacyApplication).toMatchObject({ listener_protocol: 'tcp', listener_port: 443, version: 1 });
    const customListenerApplication = await store.replaceApplication(legacyApplicationId, {
      name: legacyApplication!.name,
      fqdn: legacyApplication!.fqdn,
      business_owner: legacyApplication!.business_owner,
      technical_owner: legacyApplication!.technical_owner,
      criticality: legacyApplication!.criticality,
      status: 'published',
      vip_address: legacyApplication!.vip_address,
      listener_protocol: 'tcp',
      listener_port: 8443,
      backends: legacyApplication!.backends,
      tls_mode: legacyApplication!.tls_mode,
      certificate_profile: legacyApplication!.certificate_profile,
      logging_profile: legacyApplication!.logging_profile,
      metadata: legacyApplication!.metadata,
      expected_version: legacyApplication!.version,
    });
    expect(customListenerApplication).toMatchObject({ listener_protocol: 'tcp', listener_port: 8443, version: 2 });

    const identity = await store.createIdentity({
      username: `integration.${randomUUID()}`,
      display_name: 'Tunnel Integration User',
      kind: 'user',
      status: 'active',
      groups: ['Integration'],
      roles: [],
      attributes: {},
    });
    const device = await store.createDevice({
      external_id: `device-${randomUUID()}`,
      hostname: 'integration-client.test',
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
    const thumbprint = randomBytes(32).toString('hex');
    await store.upsertDeviceTunnelCredential(device.id, {
      certificate_thumbprint_sha256: thumbprint,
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
      user_agent: 'integration-test',
    });
    expect(authSession).not.toBeNull();
    const gatewayToken = await store.createServiceToken({
      name: `gateway-${randomUUID()}`,
      token_hash: createHash('sha256').update(randomUUID()).digest('hex'),
      roles: [],
      permissions: ['tunnel:redeem', 'tunnel:heartbeat', 'tunnel:events', 'tunnel:terminate'],
      gateway_id: gatewayId,
      mtls_certificate_thumbprint_sha256: 'bb'.repeat(32),
      expires_at: new Date(now.getTime() + 86_400_000).toISOString(),
      created_by: identity.id,
    });
    expect(await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-tunnel-session-test',
      action: 'integration.gateway.initial_activate',
      resource_type: 'tunnel_gateway',
      resource_id: gatewayId,
      result: 'success',
    }, 'integration-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(gatewayId, 'active', 0)
    ))).toMatchObject({ desired_state: 'active', control_version: 1 });
    await store.heartbeatGatewayRuntime({
      gateway_id: gatewayId,
      service_token_id: gatewayToken.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 0,
      maximum_sessions: 300,
      policy_generation: 1,
      policy_epoch: 1,
      firewall_generation: 1,
      lease_ttl_seconds: 120,
    });
    const assertionId = randomUUID();
    const tunnelInstanceId = randomUUID();
    const tokenSha256 = createHash('sha256').update(randomUUID()).digest('hex');
    const assertion = await store.createTunnelAssertionRecord({
      id: assertionId,
      identity_id: identity.id,
      user_auth_epoch: 1,
      auth_session_id: authSession!.id,
      device_id: device.id,
      application_id: legacyApplicationId,
      certificate_thumbprint_sha256: thumbprint,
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
      expires_at: new Date(now.getTime() + 120_000).toISOString(),
    });
    expect(assertion).not.toBeNull();

    const redeem = (applicationId = legacyApplicationId) => store!.auditedMutation({
      actor_type: 'service',
      actor_id: gatewayToken.id,
      action: 'integration.tunnel.redeem',
      resource_type: 'tunnel_session',
      result: 'success',
    }, 'integration-audit-key-at-least-32-bytes', (transaction) => (
      transaction.redeemTunnelAssertionAndCreateSession({
        assertion_id: assertionId,
        token_sha256: tokenSha256,
        gateway_id: gatewayId,
        gateway_service_token_id: gatewayToken.id,
        tunnel_instance_id: tunnelInstanceId,
        application_id: applicationId,
        tunnel_ip: tunnelIp,
        authorization_expires_at: new Date(now.getTime() + 28_800_000).toISOString(),
        lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
      })
    ));
    expect(await redeem(randomUUID())).toBeNull();
    const tunnel = await redeem();
    expect(tunnel).toMatchObject({
      identity_id: identity.id,
      device_id: device.id,
      application_id: legacyApplicationId,
      gateway_id: gatewayId,
      tunnel_ip: tunnelIp,
      status: 'active',
    });
    expect(new Date(tunnel!.authorization_expires_at).getTime()).toBeLessThanOrEqual(
      new Date(authSession!.expires_at).getTime(),
    );
    expect(await redeem()).toBeNull();
    await expect(pool.query(
      'UPDATE tunnel_sessions SET application_id=NULL WHERE id=$1',
      [tunnel!.id],
    )).rejects.toThrow(/application_id/u);

    expect(await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-tunnel-session-test',
      action: 'integration.gateway.drain',
      resource_type: 'tunnel_gateway',
      resource_id: gatewayId,
      result: 'success',
    }, 'integration-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(gatewayId, 'draining', 1)
    ))).toMatchObject({ desired_state: 'draining', control_version: 2 });
    expect(await store.createTunnelAssertionRecord({
      id: randomUUID(),
      identity_id: identity.id,
      user_auth_epoch: 1,
      auth_session_id: authSession!.id,
      device_id: device.id,
      application_id: legacyApplicationId,
      certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: randomUUID(),
      gateway_id: gatewayId,
      client_nonce_sha256: randomBytes(32).toString('base64url'),
      authentication_methods: ['pwd', 'totp'],
      mfa_authenticated_at: now.toISOString(),
      policy_generation: 1,
      source_zone: 'managed_clients',
      token_sha256: createHash('sha256').update(randomUUID()).digest('hex'),
      issued_at: now.toISOString(),
      not_before: now.toISOString(),
      expires_at: new Date(now.getTime() + 120_000).toISOString(),
    })).toBeNull();
    expect(await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-tunnel-session-test',
      action: 'integration.gateway.activate',
      resource_type: 'tunnel_gateway',
      resource_id: gatewayId,
      result: 'success',
    }, 'integration-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(gatewayId, 'active', 2)
    ))).toMatchObject({ desired_state: 'active', control_version: 3 });

    // Prove disable is linearized with an already in-flight redemption. The
    // redemption transaction deliberately remains uncommitted while the
    // administrator transaction begins. The latter must wait on the same
    // per-gateway advisory lock, then see and terminate the committed session.
    const raceGatewayId = `gateway-race-${randomUUID()}`;
    const raceGatewayToken = await store.createServiceToken({
      name: `gateway-race-${randomUUID()}`,
      token_hash: createHash('sha256').update(randomUUID()).digest('hex'),
      roles: [],
      permissions: ['tunnel:redeem', 'tunnel:heartbeat', 'tunnel:events', 'tunnel:terminate'],
      gateway_id: raceGatewayId,
      mtls_certificate_thumbprint_sha256: 'cc'.repeat(32),
      expires_at: new Date(now.getTime() + 86_400_000).toISOString(),
      created_by: identity.id,
    });
    expect(await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-tunnel-session-race-test',
      action: 'integration.gateway.initial_activate',
      resource_type: 'tunnel_gateway',
      resource_id: raceGatewayId,
      result: 'success',
    }, 'integration-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(raceGatewayId, 'active', 0)
    ))).toMatchObject({ desired_state: 'active', control_version: 1 });
    await store.heartbeatGatewayRuntime({
      gateway_id: raceGatewayId,
      service_token_id: raceGatewayToken.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 0,
      maximum_sessions: 300,
      policy_generation: 1,
      policy_epoch: 1,
      firewall_generation: 1,
      lease_ttl_seconds: 120,
    });
    const raceAssertionId = randomUUID();
    const raceTunnelInstanceId = randomUUID();
    const raceTokenSha256 = createHash('sha256').update(randomUUID()).digest('hex');
    expect(await store.createTunnelAssertionRecord({
      id: raceAssertionId,
      identity_id: identity.id,
      user_auth_epoch: 1,
      auth_session_id: authSession!.id,
      device_id: device.id,
      application_id: legacyApplicationId,
      certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: raceTunnelInstanceId,
      gateway_id: raceGatewayId,
      client_nonce_sha256: randomBytes(32).toString('base64url'),
      authentication_methods: ['pwd', 'totp'],
      mfa_authenticated_at: now.toISOString(),
      policy_generation: 1,
      source_zone: 'managed_clients',
      token_sha256: raceTokenSha256,
      issued_at: now.toISOString(),
      not_before: now.toISOString(),
      expires_at: new Date(now.getTime() + 120_000).toISOString(),
    })).not.toBeNull();

    const redemptionClient = await pool.connect();
    const disableClient = await pool.connect();
    let raceTunnelId: string | undefined;
    try {
      await redemptionClient.query('BEGIN');
      const redemptionStore = new PostgresStore(pool, redemptionClient);
      const raceTunnel = await redemptionStore.auditedMutation({
        actor_type: 'service',
        actor_id: raceGatewayToken.id,
        action: 'integration.race.redeem',
        resource_type: 'tunnel_session',
        result: 'success',
      }, 'integration-audit-key-at-least-32-bytes', (transaction) => (
        transaction.redeemTunnelAssertionAndCreateSession({
          assertion_id: raceAssertionId,
          token_sha256: raceTokenSha256,
          gateway_id: raceGatewayId,
          gateway_service_token_id: raceGatewayToken.id,
          tunnel_instance_id: raceTunnelInstanceId,
          application_id: legacyApplicationId,
          tunnel_ip: '10.90.30.10',
          authorization_expires_at: new Date(now.getTime() + 28_800_000).toISOString(),
          lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
        })
      ));
      expect(raceTunnel).toMatchObject({ status: 'active', gateway_id: raceGatewayId });
      raceTunnelId = raceTunnel!.id;

      await disableClient.query('BEGIN');
      const disableBackendPid = Number((
        await disableClient.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')
      ).rows[0]?.pid);
      const disableStore = new PostgresStore(pool, disableClient);
      const disablePromise = disableStore.auditedMutation({
        actor_type: 'system',
        actor_id: 'postgres-tunnel-session-race-test',
        action: 'integration.gateway.disable',
        resource_type: 'tunnel_gateway',
        resource_id: raceGatewayId,
        result: 'success',
      }, 'integration-audit-key-at-least-32-bytes', async (transaction) => {
        const state = await transaction.setGatewayDesiredState(
          raceGatewayId,
          'disabled',
          1,
        );
        const terminated = await transaction.terminateTunnelSessionsForGateway(
          raceGatewayId,
          'gateway_disabled',
        );
        return { state, terminated };
      });

      let disableIsWaiting = false;
      for (let attempt = 0; attempt < 100 && !disableIsWaiting; attempt += 1) {
        const waiting = await pool.query<{ waiting: boolean }>(
          `SELECT EXISTS(
             SELECT 1 FROM pg_locks
             WHERE pid=$1 AND locktype='advisory' AND granted=false
           ) AS waiting`,
          [disableBackendPid],
        );
        disableIsWaiting = waiting.rows[0]?.waiting === true;
        if (!disableIsWaiting) {
          await new Promise((resolve) => setTimeout(resolve, 10));
        }
      }
      expect(disableIsWaiting).toBe(true);

      await redemptionClient.query('COMMIT');
      const disabled = await disablePromise;
      expect(disabled.state).toMatchObject({
        desired_state: 'disabled',
        control_version: 2,
      });
      expect(disabled.terminated).toBe(1);
      await disableClient.query('COMMIT');
    } catch (error) {
      await redemptionClient.query('ROLLBACK').catch(() => undefined);
      await disableClient.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      await redemptionClient.query('ROLLBACK').catch(() => undefined);
      await disableClient.query('ROLLBACK').catch(() => undefined);
      redemptionClient.release();
      disableClient.release();
    }
    expect(raceTunnelId).toBeDefined();
    expect(await store.getTunnelSession(raceTunnelId!)).toMatchObject({
      status: 'terminated',
      termination_reason: 'gateway_disabled',
    });

    const policyId = randomUUID();
    await pool.query(
      `INSERT INTO policies(id,application_id,name,effect,principal_mode)
       VALUES($1,$2,$3,'deny','ANY_AUTHENTICATED_ON_DEVICE')`,
      [policyId, legacyApplicationId, `epoch-${policyId}`],
    );

    const epochBeforeBookkeeping = await store.getGatewayPolicyEpoch();
    await store.touchServiceToken(gatewayToken.id);
    expect(await store.getGatewayPolicyEpoch()).toBe(epochBeforeBookkeeping);
    await store.heartbeatGatewayRuntime({
      gateway_id: gatewayId,
      service_token_id: gatewayToken.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 1,
      maximum_sessions: 300,
      policy_generation: 1,
      policy_epoch: 1,
      firewall_generation: 1,
      lease_ttl_seconds: 120,
    });
    expect(await store.heartbeatTunnelSession(
      tunnel!.id,
      gatewayId,
      gatewayToken.id,
      new Date(now.getTime() + 240_000).toISOString(),
    )).toMatchObject({ status: 'active' });
    expect(await store.getGatewayPolicyEpoch()).toBe(epochBeforeBookkeeping);

    const policyAffectingUpdates = [
      { sql: 'UPDATE identities SET status=status WHERE id=$1', id: identity.id },
      { sql: 'UPDATE devices SET posture_state=posture_state WHERE id=$1', id: device.id },
      { sql: 'UPDATE applications SET status=status WHERE id=$1', id: legacyApplicationId },
      { sql: 'UPDATE policies SET enabled=enabled WHERE id=$1', id: policyId },
      { sql: 'UPDATE device_tunnel_credentials SET status=status WHERE device_id=$1', id: device.id },
      { sql: 'UPDATE service_tokens SET revoked_at=revoked_at WHERE id=$1', id: gatewayToken.id },
      { sql: "UPDATE tunnel_sessions SET source_zone=source_zone || '_probe' WHERE id=$1", id: tunnel!.id },
    ];
    let previousEpoch = await store.getGatewayPolicyEpoch();
    for (const update of policyAffectingUpdates) {
      await pool.query(update.sql, [update.id]);
      const currentEpoch = await store.getGatewayPolicyEpoch();
      expect(currentEpoch).toBeGreaterThan(previousEpoch);
      previousEpoch = currentEpoch;
    }

    const rollbackClient = await pool.connect();
    try {
      const committedEpoch = await store.getGatewayPolicyEpoch();
      await rollbackClient.query('BEGIN');
      await rollbackClient.query(
        'UPDATE applications SET status=status WHERE id=$1',
        [legacyApplicationId],
      );
      const transactionalEpoch = Number((
        await rollbackClient.query<{ epoch: string }>(
          'SELECT epoch::text AS epoch FROM gateway_policy_change_epoch WHERE singleton=true',
        )
      ).rows[0]?.epoch);
      expect(transactionalEpoch).toBeGreaterThan(committedEpoch);
      expect(await store.getGatewayPolicyEpoch()).toBe(committedEpoch);
      await rollbackClient.query('ROLLBACK');
      expect(await store.getGatewayPolicyEpoch()).toBe(committedEpoch);
    } finally {
      await rollbackClient.query('ROLLBACK').catch(() => undefined);
      rollbackClient.release();
    }

    const { privateKey } = generateKeyPairSync('ed25519');
    const generation = await store.nextGatewayPolicyGeneration();
    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + 300_000);
    const signed = createGatewayPolicyEnvelope({
      gatewayId,
      generation,
      policyEpoch: await store.getGatewayPolicyEpoch(),
      issuedAt: issuedAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
      tuples: [],
      keyId: 'firewall-integration-key',
      privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
    const storedSnapshot = await store.auditedMutation({
      actor_type: 'service',
      actor_id: gatewayToken.id,
      action: 'integration.gateway_policy.create',
      resource_type: 'gateway_policy_snapshot',
      result: 'success',
    }, 'integration-audit-key-at-least-32-bytes', (transaction) => (
      transaction.createGatewayPolicySnapshot({
        gateway_id: gatewayId,
        generation,
        tuple_sha256: gatewayPolicyTupleDigest([]),
        tuple_count: 0,
        issued_at: issuedAt.toISOString(),
        expires_at: expiresAt.toISOString(),
        signing_key_id: 'firewall-integration-key',
        envelope: signed.envelope,
        created_by_service_token_id: gatewayToken.id,
      })
    ));
    expect(await store.findReusableGatewayPolicySnapshot(
      gatewayId,
      storedSnapshot.tuple_sha256,
      new Date(issuedAt.getTime() + 60_000).toISOString(),
    )).toMatchObject({ generation, tuple_count: 0 });

    if (reason === 'deployment_binding_changed') {
      const stale = { ...assertion!, id: randomUUID(), tunnel_instance_id: randomUUID(),
        client_nonce_sha256: randomBytes(32).toString('base64url'), token_sha256: randomBytes(32).toString('hex') };
      expect(await store.createTunnelAssertionRecord(stale)).not.toBeNull();
      await exerciseDeploymentChanges(store, pool, legacyApplicationId, identity.id);
      expect(await store.auditedMutation({
        actor_type: 'service', actor_id: gatewayToken.id, action: 'integration.stale.redeem',
        resource_type: 'tunnel_session', result: 'denied',
      }, 'integration-audit-key-at-least-32-bytes', transaction => transaction.redeemTunnelAssertionAndCreateSession({
        assertion_id: stale.id, token_sha256: stale.token_sha256, gateway_id: gatewayId,
        gateway_service_token_id: gatewayToken.id, tunnel_instance_id: stale.tunnel_instance_id,
        application_id: legacyApplicationId, tunnel_ip: tunnelIp,
        authorization_expires_at: new Date(Date.now() + 120_000).toISOString(),
        lease_expires_at: new Date(Date.now() + 60_000).toISOString(),
      }))).toBeNull();
    } else await store.replaceDevice(device.id, {
      external_id: device.external_id,
      hostname: device.hostname,
      serial_number: device.serial_number,
      owner_identity_id: device.owner_identity_id,
      device_group: device.device_group,
      certificate_serial: device.certificate_serial,
      certificate_status: device.certificate_status,
      certificate_not_before: device.certificate_not_before,
      certificate_not_after: device.certificate_not_after,
      certificate_revoked_at: device.certificate_revoked_at,
      posture_state: device.posture_state,
      status: 'quarantined',
      attributes: device.attributes,
      last_seen_at: device.last_seen_at,
      expected_version: device.version,
    });
    expect(await store.getTunnelSession(tunnel!.id)).toMatchObject({
      status: 'terminated',
      termination_reason: reason,
    });
    const events = await store.listTunnelRevocationEvents(gatewayId, {
      after_sequence: 0,
      page_size: 10,
    });
    expect(events.next_sequence).toBe(events.items.at(-1)?.sequence);
    expect(events.items).toEqual([
      expect.objectContaining({
        session_id: tunnel!.id,
        gateway_id: gatewayId,
        tunnel_ip: tunnelIp,
        reason,
      }),
    ]);
    const emptyPage = await store.listTunnelRevocationEvents(gatewayId, {
      after_sequence: events.next_sequence,
      page_size: 10,
    });
    expect(emptyPage).toEqual({
      items: [],
      next_sequence: events.next_sequence,
    });
    const otherGatewayEvents = await store.listTunnelRevocationEvents(raceGatewayId, {
      after_sequence: 0,
      page_size: 10,
    });
    expect(otherGatewayEvents.items).toEqual([
      expect.objectContaining({
        session_id: raceTunnelId,
        gateway_id: raceGatewayId,
        reason: 'gateway_disabled',
      }),
    ]);
    expect(otherGatewayEvents.items).not.toEqual(
      expect.arrayContaining([expect.objectContaining({ session_id: tunnel!.id })]),
    );
  });
});

async function exerciseDeploymentChanges(store: PostgresStore, pool: DatabasePool, id: string, requestedBy: string) {
  const admin = await store.createIdentity({
    username: 'approver.' + randomUUID(), display_name: 'Approver', kind: 'user', status: 'active',
    groups: [], roles: ['admin'], attributes: {},
  });
  const principal: Principal = {
    auth_type: 'session', id: admin.id, subject: admin.id, roles: ['admin'], permissions: ['applications:write'],
    session_id: randomUUID(), authentication_methods: ['pwd', 'totp'], mfa_authenticated_at: new Date().toISOString(),
  };
  const guard = { require: () => async (request: { principal: Principal }) => { request.principal = principal; } } as unknown as AuthGuard;
  const fieldEncryptionKey = randomBytes(32).toString('hex');
  const app = Fastify({ logger: false });
  app.setErrorHandler((error, _request, reply) => {
    if (error instanceof DomainError) return reply.code(error.statusCode).send({ code: error.code });
    return reply.code(500).send({ code: 'UNEXPECTED' });
  });
  await registerRegistryRoutes(app, { store, audit: new AuditService(store, fieldEncryptionKey), guard, fieldEncryptionKey });
  async function approve(patch: { expected_version: number; approved_deployment_generation?: number | null; name?: string }) {
    const change = await store.createChangeRequest({
      title: 'Deploy ERP', description: 'Synthetic change', resource_type: 'application', resource_id: id,
      external_change_id: randomUUID(), evidence_sha256: randomBytes(32).toString('hex'),
      proposed_change: patch, rollback_plan: { action: 'withdraw' }, requested_by: requestedBy,
      implementation_start: new Date(Date.now() - 60_000).toISOString(), implementation_end: new Date(Date.now() + 60_000).toISOString(),
    });
    await store.transitionChangeRequest(change.id, { status: 'submitted', expected_version: 1, approved_by: null, approval_comment: null });
    await store.transitionChangeRequest(change.id, { status: 'approved', expected_version: 2, approved_by: admin.id, approval_comment: 'Reviewed' });
    return { ...patch, change_request_id: change.id };
  }
  const patch = (payload: object) => app.inject({ method: 'PATCH', url: '/applications/' + id, payload });
  try {
    const initial = { expected_version: 2, approved_deployment_generation: 7 };
    expect((await patch(initial)).json().code).toBe('APPROVED_CHANGE_REQUIRED');
    const first = await approve(initial);
    expect((await patch({ ...first, approved_deployment_generation: 8 })).json().code).toBe('APPROVED_CHANGE_REQUIRED');
    expect((await patch(first)).statusCode).toBe(200);
    const edited = await patch(await approve({ expected_version: 3, name: 'Updated ERP' }));
    expect(edited.json()).toMatchObject({ version: 4, approved_deployment_generation: 7, deployment_change_id: first.change_request_id });
    const competing = await Promise.all([8, 9].map(approved_deployment_generation => approve({ expected_version: 4, approved_deployment_generation })));
    const results = await Promise.all(competing.map(patch));
    expect(results.map(result => result.statusCode).sort()).toEqual([200, 409]);
    const losing = competing[results.findIndex(result => result.statusCode === 409)]!;
    expect((await store.getChangeRequest(losing.change_request_id))?.status).toBe('approved');
    const previous = await store.getApplication(id);
    const withdrawn = await patch(await approve({ expected_version: 5, approved_deployment_generation: null }));
    expect(withdrawn.json()).toMatchObject({ version: 6, approved_deployment_generation: null,
      deployment_high_water: previous!.approved_deployment_generation });
    const rollback = await patch(await approve({ expected_version: 6, approved_deployment_generation: 7 }));
    expect(rollback.json().code).toBe('DEPLOYMENT_GENERATION_ROLLBACK');
    const audit = await pool.query("SELECT details FROM audit_events WHERE resource_id=$1 AND details ? 'deployment_change_id'", [id]);
    expect(audit.rows).toHaveLength(3);
  } finally {
    await app.close();
  }
}
