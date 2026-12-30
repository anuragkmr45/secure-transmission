import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { createPool, type DatabasePool } from '../src/db.js';
import { runMigrations } from '../src/migrations.js';
import { PostgresStore } from '../src/store/postgres.js';

const databaseUrl = process.env.TEST_DATABASE_URL;
let store: PostgresStore | undefined;

afterAll(async () => {
  await store?.close();
});

describe.skipIf(!databaseUrl)('PostgreSQL gateway runtime leases and drain state', () => {
  it('keeps administrator control version independent from authenticated heartbeat sequence', async () => {
    const pool: DatabasePool = createPool({
      connectionString: databaseUrl!,
      max: 4,
      ssl: false,
    });
    await runMigrations(pool, join(process.cwd(), 'migrations'));
    store = new PostgresStore(pool);

    const gatewayId = `gateway-runtime-${randomUUID()}`;
    const token = await store.createServiceToken({
      name: `runtime-${randomUUID()}`,
      token_hash: createHash('sha256').update(randomUUID()).digest('hex'),
      roles: [],
      permissions: ['tunnel:heartbeat'],
      gateway_id: gatewayId,
      mtls_certificate_thumbprint_sha256: 'ab'.repeat(32),
      expires_at: new Date(Date.now() + 86_400_000).toISOString(),
      created_by: null,
    });

    const first = await store.heartbeatGatewayRuntime({
      gateway_id: gatewayId,
      service_token_id: token.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 20,
      maximum_sessions: 300,
      policy_generation: 7,
      policy_epoch: 7,
      firewall_generation: 7,
      lease_ttl_seconds: 15,
    });
    expect(first).toMatchObject({
      gateway_id: gatewayId,
      desired_state: 'disabled',
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      heartbeat_sequence: 1,
      control_version: 1,
    });
    expect(Date.parse(first!.lease_expires_at!)).toBeGreaterThan(Date.now());
    await expect(store.heartbeatGatewayRuntime({
      gateway_id: gatewayId,
      service_token_id: token.id,
      reported_state: 'degraded',
      reported_accepting_new_sessions: false,
      active_sessions: 301,
      maximum_sessions: 300,
      policy_generation: 7,
      policy_epoch: 7,
      firewall_generation: 7,
      lease_ttl_seconds: 15,
    })).rejects.toThrow();
    await expect(pool.query(
      `UPDATE gateway_runtime_states
       SET policy_generation=9007199254740992,
           firewall_generation=9007199254740992,
           policy_epoch=9007199254740992,
           heartbeat_sequence=9007199254740992,
           control_version=9007199254740992
       WHERE gateway_id=$1`,
      [gatewayId],
    )).rejects.toThrow();

    const readinessBeforeInitialActivation = await pool.query<{ accepting: boolean }>(
      `SELECT desired_state='active'
              AND reported_state='ready'
              AND reported_accepting_new_sessions
              AND policy_epoch>0
              AND lease_expires_at>clock_timestamp() AS accepting
       FROM gateway_runtime_states
       WHERE gateway_id=$1`,
      [gatewayId],
    );
    expect(readinessBeforeInitialActivation.rows[0]?.accepting).toBe(false);

    const initiallyActivated = await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-gateway-runtime-test',
      action: 'test.gateway.initial_activate',
      resource_type: 'tunnel_gateway',
      resource_id: gatewayId,
      result: 'success',
    }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(gatewayId, 'active', 1)
    ));
    expect(initiallyActivated).toMatchObject({
      desired_state: 'active',
      reported_state: 'unknown',
      reported_accepting_new_sessions: false,
      service_token_id: null,
      last_heartbeat_at: null,
      lease_expires_at: null,
      heartbeat_sequence: 1,
      control_version: 2,
    });

    const firstActiveHeartbeat = await store.heartbeatGatewayRuntime({
      gateway_id: gatewayId,
      service_token_id: token.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 20,
      maximum_sessions: 300,
      policy_generation: 7,
      policy_epoch: 7,
      firewall_generation: 7,
      lease_ttl_seconds: 15,
    });
    expect(firstActiveHeartbeat).toMatchObject({
      desired_state: 'active',
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      heartbeat_sequence: 2,
      control_version: 2,
    });

    const drained = await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-gateway-runtime-test',
      action: 'test.gateway.drain',
      resource_type: 'tunnel_gateway',
      resource_id: gatewayId,
      result: 'success',
    }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(gatewayId, 'draining', 2)
    ));
    expect(drained).toMatchObject({
      desired_state: 'draining',
      heartbeat_sequence: 2,
      control_version: 3,
    });

    const second = await store.heartbeatGatewayRuntime({
      gateway_id: gatewayId,
      service_token_id: token.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 19,
      maximum_sessions: 300,
      policy_generation: 8,
      policy_epoch: 8,
      firewall_generation: 8,
      lease_ttl_seconds: 15,
    });
    expect(second).toMatchObject({
      desired_state: 'draining',
      heartbeat_sequence: 3,
      control_version: 3,
      policy_generation: 8,
      policy_epoch: 8,
      firewall_generation: 8,
    });

    const reactivated = await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-gateway-runtime-test',
      action: 'test.gateway.reactivate',
      resource_type: 'tunnel_gateway',
      resource_id: gatewayId,
      result: 'success',
    }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(gatewayId, 'active', 3)
    ));
    expect(reactivated).toMatchObject({
      desired_state: 'active',
      reported_state: 'unknown',
      reported_accepting_new_sessions: false,
      service_token_id: null,
      last_heartbeat_at: null,
      lease_expires_at: null,
      heartbeat_sequence: 3,
      control_version: 4,
    });
    const readinessAfterActivation = await pool.query<{ accepting: boolean }>(
      `SELECT desired_state='active'
              AND reported_state='ready'
              AND reported_accepting_new_sessions
              AND policy_epoch>0
              AND lease_expires_at>clock_timestamp() AS accepting
       FROM gateway_runtime_states
       WHERE gateway_id=$1`,
      [gatewayId],
    );
    expect(readinessAfterActivation.rows[0]?.accepting).toBe(false);

    const postActivationHeartbeat = await store.heartbeatGatewayRuntime({
      gateway_id: gatewayId,
      service_token_id: token.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 18,
      maximum_sessions: 300,
      policy_generation: 9,
      policy_epoch: 9,
      firewall_generation: 9,
      lease_ttl_seconds: 15,
    });
    expect(postActivationHeartbeat).toMatchObject({
      desired_state: 'active',
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      service_token_id: token.id,
      heartbeat_sequence: 4,
      control_version: 4,
    });
    const readinessAfterHeartbeat = await pool.query<{ accepting: boolean }>(
      `SELECT desired_state='active'
              AND reported_state='ready'
              AND reported_accepting_new_sessions
              AND policy_epoch>0
              AND lease_expires_at>clock_timestamp() AS accepting
       FROM gateway_runtime_states
       WHERE gateway_id=$1`,
      [gatewayId],
    );
    expect(readinessAfterHeartbeat.rows[0]?.accepting).toBe(true);

    const redrained = await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-gateway-runtime-test',
      action: 'test.gateway.redrain',
      resource_type: 'tunnel_gateway',
      resource_id: gatewayId,
      result: 'success',
    }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(gatewayId, 'draining', 4)
    ));
    expect(redrained).toMatchObject({
      desired_state: 'draining',
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      service_token_id: token.id,
      heartbeat_sequence: 4,
      control_version: 5,
    });

    const staleUpdate = await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-gateway-runtime-test',
      action: 'test.gateway.stale_update',
      resource_type: 'tunnel_gateway',
      resource_id: gatewayId,
      result: 'success',
    }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(gatewayId, 'disabled', 1)
    ));
    expect(staleUpdate).toBeNull();

    const noSessions = await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-gateway-runtime-test',
      action: 'test.gateway.terminate',
      resource_type: 'tunnel_gateway',
      resource_id: gatewayId,
      result: 'success',
    }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
      transaction.terminateTunnelSessionsForGateway(gatewayId, 'gateway_disabled')
    ));
    expect(noSessions).toBe(0);
    expect(await store.getGatewayRuntimeState(gatewayId)).toMatchObject({
      desired_state: 'draining',
      heartbeat_sequence: 4,
      control_version: 5,
    });
    expect((await store.listGatewayRuntimeStates()).some((state) => state.gateway_id === gatewayId)).toBe(true);

    const staleGenerationHeartbeat = await store.heartbeatGatewayRuntime({
      gateway_id: gatewayId,
      service_token_id: token.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 17,
      maximum_sessions: 300,
      policy_generation: 8,
      policy_epoch: 8,
      firewall_generation: 8,
      lease_ttl_seconds: 15,
    });
    expect(staleGenerationHeartbeat).toMatchObject({
      desired_state: 'draining',
      reported_state: 'degraded',
      reported_accepting_new_sessions: false,
      heartbeat_sequence: 5,
      control_version: 5,
      policy_generation: 9,
      policy_epoch: 9,
      firewall_generation: 9,
    });

    const shortLeaseGatewayId = `gateway-short-token-${randomUUID()}`;
    const shortTokenExpiresAt = new Date(Date.now() + 10_000).toISOString();
    const shortToken = await store.createServiceToken({
      name: `runtime-short-${randomUUID()}`,
      token_hash: createHash('sha256').update(randomUUID()).digest('hex'),
      roles: [],
      permissions: ['tunnel:heartbeat'],
      gateway_id: shortLeaseGatewayId,
      mtls_certificate_thumbprint_sha256: 'cd'.repeat(32),
      expires_at: shortTokenExpiresAt,
      created_by: null,
    });
    expect(await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-gateway-runtime-test',
      action: 'test.gateway.short_lease_activate',
      resource_type: 'tunnel_gateway',
      resource_id: shortLeaseGatewayId,
      result: 'success',
    }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(shortLeaseGatewayId, 'active', 0)
    ))).toMatchObject({ desired_state: 'active', control_version: 1 });
    const clamped = await store.heartbeatGatewayRuntime({
      gateway_id: shortLeaseGatewayId,
      service_token_id: shortToken.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 0,
      maximum_sessions: 100,
      policy_generation: 1,
      policy_epoch: 1,
      firewall_generation: 1,
      lease_ttl_seconds: 120,
    });
    expect(clamped).not.toBeNull();
    expect(Date.parse(clamped!.lease_expires_at!)).toBeLessThanOrEqual(
      Date.parse(shortTokenExpiresAt),
    );
    expect(await store.revokeServiceToken(shortToken.id)).toBe(true);
    expect(await store.getGatewayRuntimeState(shortLeaseGatewayId)).toMatchObject({
      reported_state: 'unavailable',
      reported_accepting_new_sessions: false,
      service_token_id: null,
      last_heartbeat_at: null,
      lease_expires_at: null,
    });
    expect(await store.heartbeatGatewayRuntime({
      gateway_id: shortLeaseGatewayId,
      service_token_id: shortToken.id,
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
      active_sessions: 0,
      maximum_sessions: 100,
      policy_generation: 2,
      policy_epoch: 2,
      firewall_generation: 2,
      lease_ttl_seconds: 15,
    })).toBeNull();

    const preemptivelyDisabledGatewayId = `gateway-disabled-${randomUUID()}`;
    const disabledBeforeFirstHeartbeat = await store.auditedMutation({
      actor_type: 'system',
      actor_id: 'postgres-gateway-runtime-test',
      action: 'test.gateway.preemptive_disable',
      resource_type: 'tunnel_gateway',
      resource_id: preemptivelyDisabledGatewayId,
      result: 'success',
    }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
      transaction.setGatewayDesiredState(preemptivelyDisabledGatewayId, 'disabled', 0)
    ));
    expect(disabledBeforeFirstHeartbeat).toMatchObject({
      gateway_id: preemptivelyDisabledGatewayId,
      desired_state: 'disabled',
      reported_state: 'unknown',
      heartbeat_sequence: 0,
      control_version: 1,
    });
  });

  it('counts only currently enforceable active sessions in gateway runtime capacity', async () => {
    const pool: DatabasePool = createPool({
      connectionString: databaseUrl!,
      max: 4,
      ssl: false,
    });
    await runMigrations(pool, join(process.cwd(), 'migrations'));
    const testStore = new PostgresStore(pool);
    try {
      const now = new Date();
      const gatewayId = `gateway-runtime-capacity-${randomUUID()}`;
      const application = await testStore.createApplication({
        name: `Runtime Capacity Application ${randomUUID()}`,
        fqdn: `runtime-capacity-${randomUUID()}.integration.test`,
        business_owner: 'Runtime',
        technical_owner: 'Runtime',
        criticality: 'medium',
        status: 'published',
        vip_address: '10.80.0.41',
        listener_protocol: 'tcp',
        listener_port: 443,
        backends: [{ name: 'runtime-a', host: '10.81.0.41', port: 8443, protocol: 'https' }],
        tls_mode: 'reencrypt',
        certificate_profile: 'server_tls',
        logging_profile: 'full',
        metadata: {},
      });
      const identity = await testStore.createIdentity({
        username: `runtime.capacity.${randomUUID()}`,
        display_name: 'Runtime Capacity User',
        kind: 'user',
        status: 'active',
        groups: ['Runtime'],
        roles: [],
        attributes: {},
      });
      const device = await testStore.createDevice({
        external_id: `runtime-capacity-device-${randomUUID()}`,
        hostname: 'runtime-capacity.integration.test',
        serial_number: `RUNTIME-${randomUUID()}`,
        owner_identity_id: identity.id,
        device_group: 'Runtime',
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
      await testStore.upsertDeviceTunnelCredential(device.id, {
        certificate_thumbprint_sha256: certificateThumbprint,
        public_key_spki_sha256: null,
        status: 'active',
        not_before: new Date(now.getTime() - 60_000).toISOString(),
        not_after: new Date(now.getTime() + 86_400_000).toISOString(),
        revoked_at: null,
      });
      const authSession = await testStore.createSession({
        identity_id: identity.id,
        auth_epoch: 1,
        token_hash: createHash('sha256').update(randomUUID()).digest('hex'),
        roles: [],
        authentication_methods: ['pwd', 'totp'],
        authenticated_at: now.toISOString(),
        mfa_authenticated_at: now.toISOString(),
        expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
        created_ip: '127.0.0.1',
        user_agent: 'postgres-gateway-runtime-capacity-test',
      });
      expect(authSession).not.toBeNull();
      const gatewayToken = await testStore.createServiceToken({
        name: `runtime-capacity-gateway-${randomUUID()}`,
        token_hash: createHash('sha256').update(randomUUID()).digest('hex'),
        roles: [],
        permissions: ['tunnel:redeem', 'tunnel:heartbeat'],
        gateway_id: gatewayId,
        mtls_certificate_thumbprint_sha256: randomBytes(32).toString('hex'),
        expires_at: new Date(now.getTime() + 86_400_000).toISOString(),
        created_by: identity.id,
      });
      const standbyGatewayToken = await testStore.createServiceToken({
        name: `runtime-capacity-standby-gateway-${randomUUID()}`,
        token_hash: createHash('sha256').update(randomUUID()).digest('hex'),
        roles: [],
        permissions: ['tunnel:redeem', 'tunnel:heartbeat'],
        gateway_id: gatewayId,
        mtls_certificate_thumbprint_sha256: randomBytes(32).toString('hex'),
        expires_at: new Date(now.getTime() + 86_400_000).toISOString(),
        created_by: identity.id,
      });
      expect(await testStore.auditedMutation({
        actor_type: 'system',
        actor_id: 'postgres-gateway-runtime-capacity-test',
        action: 'test.gateway.runtime_capacity_activate',
        resource_type: 'tunnel_gateway',
        resource_id: gatewayId,
        result: 'success',
      }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
        transaction.setGatewayDesiredState(gatewayId, 'active', 0)
      ))).toMatchObject({ desired_state: 'active', control_version: 1 });
      await testStore.heartbeatGatewayRuntime({
        gateway_id: gatewayId,
        service_token_id: gatewayToken.id,
        reported_state: 'ready',
        reported_accepting_new_sessions: true,
        active_sessions: 0,
        maximum_sessions: 2,
        policy_generation: 1,
        policy_epoch: 1,
        firewall_generation: 1,
        lease_ttl_seconds: 120,
      });

      const misboundAssertionId = randomUUID();
      const misboundTunnelInstanceId = randomUUID();
      const misboundTokenSha256 = createHash('sha256').update(randomUUID()).digest('hex');
      expect(await testStore.createTunnelAssertionRecord({
        id: misboundAssertionId,
        identity_id: identity.id,
        user_auth_epoch: 1,
        auth_session_id: authSession!.id,
        device_id: device.id,
        application_id: application.id,
        certificate_thumbprint_sha256: certificateThumbprint,
        tunnel_instance_id: misboundTunnelInstanceId,
        gateway_id: gatewayId,
        client_nonce_sha256: randomBytes(32).toString('base64url'),
        authentication_methods: ['pwd', 'totp'],
        mfa_authenticated_at: now.toISOString(),
        policy_generation: 1,
        source_zone: 'managed_clients',
        token_sha256: misboundTokenSha256,
        issued_at: now.toISOString(),
        not_before: now.toISOString(),
        expires_at: new Date(now.getTime() + 120_000).toISOString(),
      })).not.toBeNull();
      await expect(testStore.auditedMutation({
        actor_type: 'service',
        actor_id: standbyGatewayToken.id,
        action: 'test.gateway.runtime_token_misbound_redeem',
        resource_type: 'tunnel_session',
        result: 'success',
      }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
        transaction.redeemTunnelAssertionAndCreateSession({
          assertion_id: misboundAssertionId,
          token_sha256: misboundTokenSha256,
          gateway_id: gatewayId,
          gateway_service_token_id: standbyGatewayToken.id,
          tunnel_instance_id: misboundTunnelInstanceId,
          application_id: application.id,
          tunnel_ip: '10.92.44.9',
          authorization_expires_at: new Date(now.getTime() + 28_800_000).toISOString(),
          lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
        })
      ))).resolves.toBeNull();

      await pool.query(
        `UPDATE gateway_runtime_states
         SET service_token_id=NULL,
             reported_state='unknown',
             reported_accepting_new_sessions=false,
             last_heartbeat_at=NULL,
             lease_expires_at=NULL,
             updated_at=clock_timestamp()
         WHERE gateway_id=$1`,
        [gatewayId],
      );
      expect(await testStore.createTunnelAssertionRecord({
        id: randomUUID(),
        identity_id: identity.id,
        user_auth_epoch: 1,
        auth_session_id: authSession!.id,
        device_id: device.id,
        application_id: application.id,
        certificate_thumbprint_sha256: certificateThumbprint,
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
      await testStore.heartbeatGatewayRuntime({
        gateway_id: gatewayId,
        service_token_id: gatewayToken.id,
        reported_state: 'ready',
        reported_accepting_new_sessions: true,
        active_sessions: 0,
        maximum_sessions: 2,
        policy_generation: 1,
        policy_epoch: 1,
        firewall_generation: 1,
        lease_ttl_seconds: 120,
      });

      const redeemTunnel = async (tunnelIp: string) => {
        const assertionId = randomUUID();
        const tunnelInstanceId = randomUUID();
        const tokenSha256 = createHash('sha256').update(randomUUID()).digest('hex');
        expect(await testStore.createTunnelAssertionRecord({
          id: assertionId,
          identity_id: identity.id,
          user_auth_epoch: 1,
        auth_session_id: authSession!.id,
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
          expires_at: new Date(now.getTime() + 120_000).toISOString(),
        })).not.toBeNull();
        const session = await testStore.auditedMutation({
          actor_type: 'service',
          actor_id: gatewayToken.id,
          action: 'test.gateway.runtime_capacity_redeem',
          resource_type: 'tunnel_session',
          result: 'success',
        }, 'gateway-runtime-test-audit-key-at-least-32-bytes', (transaction) => (
          transaction.redeemTunnelAssertionAndCreateSession({
            assertion_id: assertionId,
            token_sha256: tokenSha256,
            gateway_id: gatewayId,
            gateway_service_token_id: gatewayToken.id,
            tunnel_instance_id: tunnelInstanceId,
            application_id: application.id,
            tunnel_ip: tunnelIp,
            authorization_expires_at: new Date(now.getTime() + 28_800_000).toISOString(),
            lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
          })
        ));
        expect(session).toMatchObject({ status: 'active', gateway_id: gatewayId });
        return session!;
      };

      const liveSession = await redeemTunnel('10.92.44.10');
      const staleSession = await redeemTunnel('10.92.44.11');
      await pool.query(
        `UPDATE tunnel_sessions
         SET started_at=clock_timestamp()-make_interval(secs=>10),
             last_heartbeat_at=clock_timestamp()-make_interval(secs=>10),
             lease_expires_at=clock_timestamp()-make_interval(secs=>5),
             updated_at=clock_timestamp(),
             version=version+1
         WHERE id=$1`,
        [staleSession.id],
      );
      const unswept = await pool.query<{ active_count: number }>(
        "SELECT count(*)::integer AS active_count FROM tunnel_sessions WHERE gateway_id=$1 AND status='active'",
        [gatewayId],
      );
      expect(unswept.rows[0]?.active_count).toBe(2);

      const refreshed = await testStore.heartbeatGatewayRuntime({
        gateway_id: gatewayId,
        service_token_id: gatewayToken.id,
        reported_state: 'ready',
        reported_accepting_new_sessions: true,
        active_sessions: 0,
        maximum_sessions: 2,
        policy_generation: 1,
        policy_epoch: 1,
        firewall_generation: 1,
        lease_ttl_seconds: 120,
      });
      expect(refreshed).toMatchObject({
        gateway_id: gatewayId,
        active_sessions: 1,
      });

      await pool.query(
        `UPDATE gateway_runtime_states
         SET active_sessions=0,
             updated_at=clock_timestamp()
         WHERE gateway_id=$1`,
        [gatewayId],
      );
      await expect(testStore.heartbeatTunnelSession(
        liveSession.id,
        gatewayId,
        gatewayToken.id,
        new Date(now.getTime() + 240_000).toISOString(),
      )).resolves.toBeNull();
      expect(await testStore.getTunnelSession(liveSession.id)).toMatchObject({
        status: 'terminated',
        termination_reason: 'heartbeat_security_state_rejected',
      });

      await testStore.heartbeatGatewayRuntime({
        gateway_id: gatewayId,
        service_token_id: gatewayToken.id,
        reported_state: 'ready',
        reported_accepting_new_sessions: true,
        active_sessions: 0,
        maximum_sessions: 2,
        policy_generation: 1,
        policy_epoch: 1,
        firewall_generation: 1,
        lease_ttl_seconds: 120,
      });
      const replacementLiveSession = await redeemTunnel('10.92.44.12');

      await pool.query(
        `UPDATE gateway_runtime_states
         SET last_heartbeat_at=clock_timestamp()-make_interval(secs=>10),
             lease_expires_at=clock_timestamp()-make_interval(secs=>5),
             updated_at=clock_timestamp()
         WHERE gateway_id=$1`,
        [gatewayId],
      );
      expect((await testStore.getGatewayPolicyMaterial(gatewayId)).sessions).toHaveLength(0);
      await expect(testStore.heartbeatTunnelSession(
        replacementLiveSession.id,
        gatewayId,
        gatewayToken.id,
        new Date(now.getTime() + 240_000).toISOString(),
      )).resolves.toBeNull();
      expect(await testStore.getTunnelSession(replacementLiveSession.id)).toMatchObject({
        status: 'terminated',
        termination_reason: 'heartbeat_security_state_rejected',
      });
    } finally {
      await testStore.close();
    }
  });
});
