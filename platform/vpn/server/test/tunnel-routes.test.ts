import { randomBytes } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { buildApp } from '../src/app.js';
import { deriveCsrfToken } from '../src/auth/crypto.js';
import { verifyGatewayPolicyEnvelopeSignature } from '../src/domain/gateway-policy-snapshot.js';
import type { SessionPrincipalRecord } from '../src/store/types.js';
import type { Application, Device, Policy, GatewayPolicyTuple, GatewayRuntimeState, TunnelSession } from '../src/types.js';
import {
  allowPolicy,
  credential,
  currentGatewayPolicyRuntimeState,
  dependencies,
  device,
  deviceId,
  establishApplicationSession,
  gatewayHeaders,
  identity,
  identityId,
  issue,
  malformedSessionResponseTestTimeoutMs,
  now,
  postureReport,
  protectedApplication,
  serviceTokenId,
  sessionId,
  sessionSecret,
  thumbprint,
  tunnelInstanceId,
  tunnelIp,
  v2TunnelAssertionSigning,
  verifiedCertificateHeaders,
} from './tunnel-harness.js';

describe('tunnel assertion routes', () => {
  it('requires a verified device certificate before issuing an assertion', async () => {
    const app = await buildApp(dependencies());
    const response = await issue(app, false);
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_REQUIRED');
    await app.close();
  });

  it('requires one exact registered and authorized application before issuing an assertion', async () => {
    const app = await buildApp(dependencies());
    const headers = {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      ...verifiedCertificateHeaders,
    };
    const base = {
      tunnel_instance_id: tunnelInstanceId,
      client_nonce: randomBytes(32).toString('base64url'),
      gateway_id: 'gateway-rack-a-01',
    };
    const missing = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers,
      payload: base,
    });
    expect(missing.statusCode).toBe(400);

    const unknown = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers,
      payload: { ...base, application_id: '99999999-9999-4999-8999-999999999999' },
    });
    expect(unknown.statusCode).toBe(403);
    expect(unknown.json().error.code).toBe('APPLICATION_TUNNEL_ACCESS_DENIED');
    await app.close();
  });

  it('rejects certificate identity headers from an untrusted immediate peer', async () => {
    const deps = dependencies();
    deps.config.tunnelBroker!.mtlsProxyCidrs = ['192.0.2.0/24'];
    const app = await buildApp(deps);
    const response = await issue(app);
    expect(response.statusCode).toBe(400);
    expect(response.json().error.code).toBe('UNTRUSTED_MTLS_PROXY');
    await app.close();
  });

  it('requires the same verified mTLS boundary for gateway service calls', async () => {
    const app = await buildApp(dependencies());
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        authorization: 'Bearer st_service_test_gateway_token_abcdefghijklmnopqrstuvwxyz',
      },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_REQUIRED');
    await app.close();
  });

  it('returns a stable empty revocation cursor to the bound gateway', async () => {
    const app = await buildApp(dependencies());
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/revocations?after_sequence=7&page_size=10',
      headers: gatewayHeaders,
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ items: [], next_sequence: 7 });
    await app.close();
  });

  it('fails closed when revocation stream output is not bound to the gateway principal', async () => {
    const deps = dependencies();
    deps.testState.setRevocationPage({
      items: [{
        sequence: 8,
        session_id: '55555555-5555-4555-8555-555555555555',
        gateway_id: 'gateway-rack-b-02',
        tunnel_ip: '10.90.10.21',
        reason: 'device_revoked',
        occurred_at: now.toISOString(),
      }],
      next_sequence: 8,
    });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/revocations?after_sequence=7&page_size=10',
      headers: gatewayHeaders,
    });
    expect(response.statusCode).toBe(500);
    expect(response.json().error.code).toBe('INVALID_TUNNEL_REVOCATION_PAGE');
    await app.close();
  });

  it('fails closed when revocation stream output carries unsupported members', async () => {
    for (const page of [
      {
        items: [],
        next_sequence: 7,
        injected_admin_override: true,
      },
      {
        items: [{
          sequence: 8,
          session_id: '55555555-5555-4555-8555-555555555555',
          gateway_id: 'gateway-rack-a-01',
          tunnel_ip: '10.90.10.21',
          reason: 'device_revoked',
          occurred_at: now.toISOString(),
          injected_admin_override: true,
        }],
        next_sequence: 8,
      },
    ]) {
      const deps = dependencies();
      deps.testState.setRevocationPage(page);
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/revocations?after_sequence=7&page_size=10',
        headers: gatewayHeaders,
      });
      expect(response.statusCode).toBe(500);
      expect(response.json().error.code).toBe('INVALID_TUNNEL_REVOCATION_PAGE');
      await app.close();
    }
  });

  it('fails closed when revocation stream output carries noncanonical timestamps', async () => {
    for (const occurredAt of [
      '2026-07-23T06:00:15Z',
      '2026-07-23T06:00:15.000+00:00',
    ]) {
      const deps = dependencies();
      deps.testState.setRevocationPage({
        items: [{
          sequence: 8,
          session_id: '55555555-5555-4555-8555-555555555555',
          gateway_id: 'gateway-rack-a-01',
          tunnel_ip: '10.90.10.21',
          reason: 'device_revoked',
          occurred_at: occurredAt,
        }],
        next_sequence: 8,
      });
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/revocations?after_sequence=7&page_size=10',
        headers: gatewayHeaders,
      });
      expect(response.statusCode).toBe(500);
      expect(response.json().error.code).toBe('INVALID_TUNNEL_REVOCATION_PAGE');
      await app.close();
    }
  });

  it('fails closed when revocation stream output carries noncanonical identity or IP fields', async () => {
    for (const eventPatch of [
      {
        session_id: '55555555-5555-4555-8555-AAAAAAAAAAAA',
      },
      {
        tunnel_ip: '10.090.10.21',
      },
    ]) {
      const deps = dependencies();
      deps.testState.setRevocationPage({
        items: [{
          sequence: 8,
          session_id: '55555555-5555-4555-8555-555555555555',
          gateway_id: 'gateway-rack-a-01',
          tunnel_ip: '10.90.10.21',
          reason: 'device_revoked',
          occurred_at: now.toISOString(),
          ...eventPatch,
        }],
        next_sequence: 8,
      });
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/revocations?after_sequence=7&page_size=10',
        headers: gatewayHeaders,
      });
      expect(response.statusCode).toBe(500);
      expect(response.json().error.code).toBe('INVALID_TUNNEL_REVOCATION_PAGE');
      await app.close();
    }
  });

  it('binds a gateway bearer token to exactly one mTLS certificate', async () => {
    const app = await buildApp(dependencies('dd'.repeat(32)));
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('GATEWAY_MTLS_BINDING_MISMATCH');
    await app.close();
  });

  it('returns only independently addressed gateways with a fresh confirmed firewall lease', async () => {
    const app = await buildApp(dependencies());
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      device_id: deviceId,
      items: [{
        gateway_id: 'gateway-rack-a-01',
        protocol: 'ikev2',
        host: '192.0.2.10',
        port: 500,
        nat_traversal_port: 4500,
        security_profiles: [
          'ikev2-classical-p384-aes256gcm-sha384-v1',
          'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1',
        ],
        policy_generation: 42,
        policy_epoch: 1,
      }],
    });
    await app.close();
  });

  it('denies endpoint discovery and assertion issuance without a recent posture report', async () => {
    const deps = dependencies(thumbprint, { postureReport: null });
    const app = await buildApp(deps);
    const endpoints = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    const assertion = await issue(app);

    expect(endpoints.statusCode).toBe(403);
    expect(endpoints.json().error.code).toBe('DEVICE_POSTURE_REPORT_REQUIRED');
    expect(assertion.statusCode).toBe(403);
    expect(assertion.json().error.code).toBe('DEVICE_POSTURE_REPORT_REQUIRED');
    await app.close();
  });

  it('denies assertion issuance at the configured posture age boundary', async () => {
    const staleAt = new Date(Date.now() - 900_000).toISOString();
    const app = await buildApp(dependencies(thumbprint, {
      postureReport: postureReport(staleAt),
    }));
    const response = await issue(app);

    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEVICE_POSTURE_REPORT_STALE');
    await app.close();
  });

  it('does not disclose gateway endpoints to a quarantined enrolled device', async () => {
    const deps = dependencies();
    deps.testState.setDevice({ ...device, status: 'quarantined' });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('DEVICE_SECURITY_STATE_INVALID');
    await app.close();
  });

  it('fails closed on malformed stored credential or device certificate validity windows', async () => {
    const malformedCredential = dependencies();
    malformedCredential.testState.setCredential({ ...credential, not_after: 'not-a-timestamp' });
    const credentialApp = await buildApp(malformedCredential);
    const credentialResponse = await credentialApp.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(credentialResponse.statusCode).toBe(403);
    expect(credentialResponse.json().error.code).toBe('DEVICE_NOT_ENROLLED');
    await credentialApp.close();

    const malformedDevice = dependencies();
    malformedDevice.testState.setDevice({ ...device, certificate_not_before: 'not-a-timestamp' });
    const deviceApp = await buildApp(malformedDevice);
    const deviceResponse = await deviceApp.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(deviceResponse.statusCode).toBe(403);
    expect(deviceResponse.json().error.code).toBe('DEVICE_SECURITY_STATE_INVALID');
    await deviceApp.close();
  });

  it('denies endpoint discovery and assertion issue when the gateway readiness lease is stale', async () => {
    const deps = dependencies();
    deps.testState.setGatewayRuntimeState({
      ...deps.testState.gatewayRuntimeState(),
      lease_expires_at: new Date(Date.now() - 1_000).toISOString(),
    });
    const app = await buildApp(deps);
    const endpoints = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(endpoints.statusCode).toBe(503);
    expect(endpoints.json().error.code).toBe('NO_HEALTHY_GATEWAY');
    const assertion = await issue(app);
    expect(assertion.statusCode).toBe(503);
    expect(assertion.json().error.code).toBe('GATEWAY_NOT_ACCEPTING');
    await app.close();
  });

  it('denies endpoint discovery and assertion issue when runtime readiness lacks a current service-token binding', async () => {
    const cases: Array<{
      name: string;
      serviceTokenId: GatewayRuntimeState['service_token_id'];
    }> = [
      { name: 'missing service token', serviceTokenId: null },
      { name: 'noncanonical service token', serviceTokenId: 'not-a-service-token-id' },
    ];
    for (const item of cases) {
      const deps = dependencies();
      deps.testState.setGatewayRuntimeState({
        ...deps.testState.gatewayRuntimeState(),
        service_token_id: item.serviceTokenId,
      });
      const app = await buildApp(deps);
      const endpoints = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/endpoints',
        headers: {
          cookie: 'st_session=test-session-value',
          ...verifiedCertificateHeaders,
        },
      });
      expect(endpoints.statusCode, item.name).toBe(503);
      expect(endpoints.json().error.code, item.name).toBe('NO_HEALTHY_GATEWAY');
      const assertion = await issue(app);
      expect(assertion.statusCode, item.name).toBe(503);
      expect(assertion.json().error.code, item.name).toBe('GATEWAY_NOT_ACCEPTING');
      await app.close();
    }
  });

  it('fails closed when stored gateway heartbeat timestamps are missing, malformed, or from the future', async () => {
    const cases: Array<{
      name: string;
      patch: Partial<GatewayRuntimeState>;
    }> = [
      {
        name: 'missing last heartbeat',
        patch: { last_heartbeat_at: null },
      },
      {
        name: 'malformed last heartbeat',
        patch: { last_heartbeat_at: 'not-a-timestamp' },
      },
      {
        name: 'future last heartbeat',
        patch: { last_heartbeat_at: new Date(Date.now() + 60_000).toISOString() },
      },
      {
        name: 'lease before last heartbeat',
        patch: {
          last_heartbeat_at: new Date(Date.now()).toISOString(),
          lease_expires_at: new Date(Date.now() - 60_000).toISOString(),
        },
      },
    ];
    for (const item of cases) {
      const deps = dependencies();
      deps.testState.setGatewayRuntimeState({
        ...deps.testState.gatewayRuntimeState(),
        ...item.patch,
      });
      const app = await buildApp(deps);
      const endpoints = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/endpoints',
        headers: {
          cookie: 'st_session=test-session-value',
          ...verifiedCertificateHeaders,
        },
      });
      expect(endpoints.statusCode, item.name).toBe(503);
      expect(endpoints.json().error.code, item.name).toBe('NO_HEALTHY_GATEWAY');
      const assertion = await issue(app);
      expect(assertion.statusCode, item.name).toBe(503);
      expect(assertion.json().error.code, item.name).toBe('GATEWAY_NOT_ACCEPTING');
      await app.close();
    }
  });

  it('fails closed when stored gateway readiness numeric fields are malformed', async () => {
    const baseline = dependencies().testState.gatewayRuntimeState();
    const cases: Array<{
      name: string;
      patch: Partial<GatewayRuntimeState>;
    }> = [
      {
        name: 'negative active sessions',
        patch: { active_sessions: -1 },
      },
      {
        name: 'non-safe maximum sessions',
        patch: { maximum_sessions: Number.MAX_SAFE_INTEGER + 1 },
      },
      {
        name: 'fractional policy generation',
        patch: { policy_generation: 42.5, firewall_generation: 42.5 },
      },
      {
        name: 'non-safe policy epoch',
        patch: { policy_epoch: Number.MAX_SAFE_INTEGER + 1 },
      },
      {
        name: 'fractional firewall generation',
        patch: { firewall_generation: 42.5 },
      },
    ];

    for (const item of cases) {
      const deps = dependencies();
      deps.testState.setGatewayRuntimeState({
        ...baseline,
        ...item.patch,
      });
      const app = await buildApp(deps);
      const endpoints = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/endpoints',
        headers: {
          cookie: 'st_session=test-session-value',
          ...verifiedCertificateHeaders,
        },
      });
      expect(endpoints.statusCode, item.name).toBe(503);
      expect(endpoints.json().error.code, item.name).toBe('NO_HEALTHY_GATEWAY');
      const assertion = await issue(app);
      expect(assertion.statusCode, item.name).toBe(503);
      expect(assertion.json().error.code, item.name).toBe('GATEWAY_NOT_ACCEPTING');
      await app.close();
    }
  });

  it('fails closed when the runtime store returns readiness for another gateway', async () => {
    const deps = dependencies();
    deps.testState.setGatewayRuntimeLookupOverride({
      ...deps.testState.gatewayRuntimeState(),
      gateway_id: 'gateway-rack-b-02',
    });
    const app = await buildApp(deps);

    const assertion = await issue(app);

    expect(assertion.statusCode).toBe(503);
    expect(assertion.json().error.code).toBe('GATEWAY_NOT_ACCEPTING');
    await app.close();
  });

  it('does not publish endpoints when the runtime store returns duplicate rows for a gateway', async () => {
    const deps = dependencies();
    const runtime = deps.testState.gatewayRuntimeState();
    deps.testState.setGatewayRuntimeListOverride([
      runtime,
      {
        ...runtime,
        active_sessions: 12,
        heartbeat_sequence: runtime.heartbeat_sequence + 1,
      },
    ]);
    const app = await buildApp(deps);

    const endpoints = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });

    expect(endpoints.statusCode).toBe(503);
    expect(endpoints.json().error.code).toBe('NO_HEALTHY_GATEWAY');
    await app.close();
  });

  it('issues assertions for the exact gateway-applied firewall generation, not unrelated artifact generations', async () => {
    const app = await buildApp(dependencies(thumbprint, { latestArtifactGeneration: 43 }));
    const assertion = await issue(app);
    expect(assertion.statusCode).toBe(200);
    expect(assertion.json()).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      policy_generation: 42,
    });
    await app.close();
  });

  it('accepts authenticated gateway readiness only for the exact applied generation', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const unsafe = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 43,
        policy_epoch: 1,
        firewall_generation: 42,
      },
    });
    expect(unsafe.statusCode).toBe(422);
    expect(unsafe.json().error.code).toBe('UNSAFE_GATEWAY_READINESS');

    const missingEpoch = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 43,
        policy_epoch: 0,
        firewall_generation: 43,
      },
    });
    expect(missingEpoch.statusCode).toBe(422);
    expect(missingEpoch.json().error.code).toBe('UNSAFE_GATEWAY_READINESS');

    const misleadingReadyWithoutAcceptance = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: false,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 0,
        policy_epoch: 0,
        firewall_generation: 0,
      },
    });
    expect(misleadingReadyWithoutAcceptance.statusCode).toBe(422);
    expect(misleadingReadyWithoutAcceptance.json().error.code).toBe(
      'UNSAFE_GATEWAY_READINESS',
    );

    const misleadingReadyWithMismatchedFirewall = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: false,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 43,
        policy_epoch: 2,
        firewall_generation: 42,
      },
    });
    expect(misleadingReadyWithMismatchedFirewall.statusCode).toBe(422);
    expect(misleadingReadyWithMismatchedFirewall.json().error.code).toBe(
      'UNSAFE_GATEWAY_READINESS',
    );

    const safe = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 43,
        policy_epoch: 2,
        firewall_generation: 43,
      },
    });
    expect(safe.statusCode).toBe(200);
    expect(safe.json()).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      desired_state: 'active',
      effective_accepting_new_sessions: true,
      heartbeat_sequence: 2,
    });

    const stale = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 42,
        policy_epoch: 1,
        firewall_generation: 42,
      },
    });
    expect(stale.statusCode).toBe(200);
    expect(stale.json()).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      desired_state: 'active',
      effective_accepting_new_sessions: false,
      heartbeat_sequence: 3,
    });
    expect(deps.testState.gatewayRuntimeState()).toMatchObject({
      reported_state: 'degraded',
      reported_accepting_new_sessions: false,
      policy_generation: 43,
      policy_epoch: 2,
      firewall_generation: 43,
    });

    const recovered = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 44,
        policy_epoch: 3,
        firewall_generation: 44,
      },
    });
    expect(recovered.statusCode).toBe(200);
    expect(recovered.json()).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      desired_state: 'active',
      effective_accepting_new_sessions: true,
      heartbeat_sequence: 4,
    });

    deps.testState.rejectGatewayHeartbeatCredential();
    const revokedDuringRequest = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: {
        reported_state: 'ready',
        accepting_new_sessions: true,
        active_sessions: 20,
        maximum_sessions: 300,
        policy_generation: 44,
        policy_epoch: 3,
        firewall_generation: 44,
      },
    });
    expect(revokedDuringRequest.statusCode).toBe(403);
    expect(revokedDuringRequest.json().error.code).toBe(
      'GATEWAY_CREDENTIAL_INACTIVE',
    );
    await app.close();
  });

  it('lets a named administrator drain a gateway and immediately blocks new assertions', async () => {
    const deps = dependencies(thumbprint, { administrator: true });
    const app = await buildApp(deps);
    const listed = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateways',
      headers: {
        cookie: 'st_session=test-session-value',
      },
    });
    expect(listed.statusCode).toBe(200);
    expect(listed.json()).toMatchObject({
      items: [{
        gateway_id: 'gateway-rack-a-01',
        endpoint: {
          protocol: 'ikev2',
          host: '192.0.2.10',
          port: 500,
          nat_traversal_port: 4500,
          security_profiles: [
            'ikev2-classical-p384-aes256gcm-sha384-v1',
            'ikev2-hybrid-mlkem768-aes256gcm-sha384-v1',
          ],
        },
        effective_accepting_new_sessions: true,
      }],
    });
    const response = await app.inject({
      method: 'PATCH',
      url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: {
        desired_state: 'draining',
        expected_control_version: 1,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      desired_state: 'draining',
      control_version: 2,
      effective_accepting_new_sessions: false,
    });
    const conflict = await app.inject({
      method: 'PATCH',
      url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: {
        desired_state: 'active',
        expected_control_version: 1,
      },
    });
    expect(conflict.statusCode).toBe(409);
    expect(conflict.json().error.code).toBe('VERSION_CONFLICT');
    expect(deps.testState.auditEvents().at(-1)).toMatchObject({
      action: 'tunnel.gateway.desired_state.set',
      result: 'failure',
    });
    const assertion = await issue(app);
    expect(assertion.statusCode).toBe(503);
    expect(assertion.json().error.code).toBe('GATEWAY_NOT_ACCEPTING');
    await app.close();
  });

  it('rejects gateway lifecycle mutation without current administrator MFA evidence', async () => {
    const administratorHeaders = {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
    };
    for (const item of [
      {
        name: 'missing MFA method',
        sessionPatch: { authentication_methods: ['pwd'] },
        expectedCode: 'MFA_SESSION_REQUIRED',
      },
      {
        name: 'stale MFA timestamp',
        sessionPatch: {
          authentication_methods: ['pwd', 'totp'],
          mfa_authenticated_at: new Date(Date.now() - (9 * 60 * 60 * 1000)).toISOString(),
        },
        expectedCode: 'MFA_FRESHNESS_REQUIRED',
      },
    ] satisfies Array<{
      name: string;
      sessionPatch: Partial<SessionPrincipalRecord['session']>;
      expectedCode: string;
    }>) {
      const deps = dependencies(thumbprint, {
        administrator: true,
        sessionPatch: item.sessionPatch,
      });
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'PATCH',
        url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
        headers: administratorHeaders,
        payload: {
          desired_state: 'draining',
          expected_control_version: 1,
        },
      });
      expect(response.statusCode, item.name).toBe(403);
      expect(response.json().error.code, item.name).toBe(item.expectedCode);
      expect(deps.testState.auditEvents(), item.name).toHaveLength(0);
      await app.close();
    }
  });

  it('rejects device tunnel credential mutation without current administrator MFA evidence', async () => {
    const administratorHeaders = {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
    };
    const payload = {
      certificate_thumbprint_sha256: 'ab'.repeat(32),
      public_key_spki_sha256: null,
      status: 'active',
      not_before: new Date(now.getTime() - 60_000).toISOString(),
      not_after: new Date(now.getTime() + 86_400_000).toISOString(),
      revoked_at: null,
      expected_version: 1,
    };
    for (const item of [
      {
        name: 'missing MFA method',
        sessionPatch: { authentication_methods: ['pwd'] },
        expectedCode: 'MFA_SESSION_REQUIRED',
      },
      {
        name: 'stale MFA timestamp',
        sessionPatch: {
          authentication_methods: ['pwd', 'totp'],
          mfa_authenticated_at: new Date(Date.now() - (9 * 60 * 60 * 1000)).toISOString(),
        },
        expectedCode: 'MFA_FRESHNESS_REQUIRED',
      },
    ] satisfies Array<{
      name: string;
      sessionPatch: Partial<SessionPrincipalRecord['session']>;
      expectedCode: string;
    }>) {
      const deps = dependencies(thumbprint, {
        administrator: true,
        sessionPatch: item.sessionPatch,
      });
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'PUT',
        url: `/api/v1/devices/${deviceId}/tunnel-credential`,
        headers: administratorHeaders,
        payload,
      });
      expect(response.statusCode, item.name).toBe(403);
      expect(response.json().error.code, item.name).toBe(item.expectedCode);
      expect(deps.testState.auditEvents(), item.name).toHaveLength(0);
      await app.close();
    }
  });

  it('requires the certificate lifecycle API instead of overwriting an enrolled credential', async () => {
    const deps = dependencies(thumbprint, { administrator: true });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'PUT',
      url: `/api/v1/devices/${deviceId}/tunnel-credential`,
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: {
        certificate_thumbprint_sha256: 'AB'.repeat(32),
        public_key_spki_sha256: 'CD'.repeat(32),
        status: 'active',
        not_before: new Date(now.getTime() - 60_000).toISOString(),
        not_after: new Date(now.getTime() + 86_400_000).toISOString(),
        revoked_at: null,
        expected_version: 1,
      },
    });
    expect(response.statusCode).toBe(409);
    expect(response.json().error.code).toBe('DEVICE_CERTIFICATE_LIFECYCLE_REQUIRED');
    expect(deps.testState.auditEvents()).toHaveLength(0);
    await app.close();
  });

  it('records immutable generation history during initial credential commissioning', async () => {
    const deps = dependencies(thumbprint, { administrator: true });
    deps.testState.setCredential(null);
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'PUT',
      url: `/api/v1/devices/${deviceId}/tunnel-credential`,
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: {
        certificate_thumbprint_sha256: 'AB'.repeat(32),
        public_key_spki_sha256: 'CD'.repeat(32),
        status: 'active',
        not_before: new Date(now.getTime() - 60_000).toISOString(),
        not_after: new Date(now.getTime() + 86_400_000).toISOString(),
        revoked_at: null,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      device_id: deviceId,
      certificate_thumbprint_sha256: 'ab'.repeat(32),
      public_key_spki_sha256: 'cd'.repeat(32),
      status: 'active',
      version: 1,
    });
    expect(deps.testState.certificateGeneration()).toMatchObject({
      certificate_serial: device.certificate_serial,
      certificate_thumbprint_sha256: 'ab'.repeat(32),
      status: 'active',
    });
    expect(deps.testState.auditEvents().at(-1)).toMatchObject({
      action: 'device.tunnel_credential.upsert',
      result: 'success',
    });
    await app.close();
  });

  it('rejects admin tunnel session termination without current administrator MFA evidence', async () => {
    const administratorHeaders = {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
    };
    for (const item of [
      {
        name: 'missing MFA method',
        sessionPatch: { authentication_methods: ['pwd'] },
        expectedCode: 'MFA_SESSION_REQUIRED',
      },
      {
        name: 'stale MFA timestamp',
        sessionPatch: {
          authentication_methods: ['pwd', 'totp'],
          mfa_authenticated_at: new Date(Date.now() - (9 * 60 * 60 * 1000)).toISOString(),
        },
        expectedCode: 'MFA_FRESHNESS_REQUIRED',
      },
    ] satisfies Array<{
      name: string;
      sessionPatch: Partial<SessionPrincipalRecord['session']>;
      expectedCode: string;
    }>) {
      const deps = dependencies(thumbprint, {
        administrator: true,
        sessionPatch: item.sessionPatch,
      });
      const app = await buildApp(deps);
      const response = await app.inject({
        method: 'POST',
        url: '/api/v1/tunnel/sessions/55555555-5555-4555-8555-555555555555/terminate',
        headers: administratorHeaders,
        payload: { reason: 'operator_test' },
      });
      expect(response.statusCode, item.name).toBe(403);
      expect(response.json().error.code, item.name).toBe(item.expectedCode);
      expect(deps.testState.tunnelSessionTerminationAttempts(), item.name).toBe(0);
      expect(deps.testState.auditEvents(), item.name).toHaveLength(0);
      await app.close();
    }
  });

  it('audits admin tunnel session termination after current administrator MFA evidence', async () => {
    const deps = dependencies(thumbprint, { administrator: true });
    const app = await buildApp(deps);
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
        ...verifiedCertificateHeaders,
      },
      payload: {
        application_id: protectedApplication.id,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        gateway_id: 'gateway-rack-a-01',
      },
    });
    expect(issueResponse.statusCode).toBe(200);
    const issued = issueResponse.json();
    const redeemResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemResponse.statusCode).toBe(200);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/sessions/55555555-5555-4555-8555-555555555555/terminate',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: { reason: 'operator_test' },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      session_id: '55555555-5555-4555-8555-555555555555',
      status: 'terminated',
      version: 2,
    });
    expect(deps.testState.tunnelSessionTerminationAttempts()).toBe(1);
    expect(deps.testState.auditEvents().at(-1)).toMatchObject({
      action: 'tunnel.session.terminate_by_admin',
      result: 'success',
    });
    await app.close();
  });

  it('requires a fresh authenticated heartbeat after gateway reactivation', async () => {
    const deps = dependencies(thumbprint, { administrator: true });
    const app = await buildApp(deps);
    const administratorHeaders = {
      cookie: 'st_session=test-session-value',
      origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
    };
    const heartbeatPayload = {
      reported_state: 'ready',
      accepting_new_sessions: true,
      active_sessions: 0,
      maximum_sessions: 300,
      policy_generation: 43,
      policy_epoch: 2,
      firewall_generation: 43,
    };

    const drained = await app.inject({
      method: 'PATCH',
      url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
      headers: administratorHeaders,
      payload: {
        desired_state: 'draining',
        expected_control_version: 1,
      },
    });
    expect(drained.statusCode).toBe(200);
    const heartbeatWhileDraining = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: heartbeatPayload,
    });
    expect(heartbeatWhileDraining.statusCode).toBe(200);
    expect(heartbeatWhileDraining.json()).toMatchObject({
      desired_state: 'draining',
      effective_accepting_new_sessions: false,
    });
    expect(deps.testState.gatewayRuntimeState()).toMatchObject({
      desired_state: 'draining',
      reported_state: 'ready',
      reported_accepting_new_sessions: true,
    });

    const reactivated = await app.inject({
      method: 'PATCH',
      url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
      headers: administratorHeaders,
      payload: {
        desired_state: 'active',
        expected_control_version: 2,
      },
    });
    expect(reactivated.statusCode).toBe(200);
    expect(reactivated.json()).toMatchObject({
      desired_state: 'active',
      reported_state: 'unknown',
      reported_accepting_new_sessions: false,
      lease_expires_at: null,
      effective_accepting_new_sessions: false,
    });
    const beforeFreshHeartbeat = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(beforeFreshHeartbeat.statusCode).toBe(503);
    expect(beforeFreshHeartbeat.json().error.code).toBe('NO_HEALTHY_GATEWAY');

    const freshHeartbeat = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/gateways/heartbeat',
      headers: gatewayHeaders,
      payload: heartbeatPayload,
    });
    expect(freshHeartbeat.statusCode).toBe(200);
    const afterFreshHeartbeat = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/endpoints',
      headers: {
        cookie: 'st_session=test-session-value',
        ...verifiedCertificateHeaders,
      },
    });
    expect(afterFreshHeartbeat.statusCode).toBe(200);
    await app.close();
  });

  it('disabling a gateway terminates its active sessions in the same audited mutation', async () => {
    const app = await buildApp(dependencies(thumbprint, { administrator: true }));
    const response = await app.inject({
      method: 'PATCH',
      url: '/api/v1/tunnel/gateways/gateway-rack-a-01',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: {
        desired_state: 'disabled',
        expected_control_version: 1,
      },
    });
    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      desired_state: 'disabled',
      effective_accepting_new_sessions: false,
      terminated_sessions: 2,
    });
    await app.close();
  });

  it('issues an MFA/device-bound assertion without exposing the clear nonce in its claims', async () => {
    const app = await buildApp(dependencies());
    const issueResponse = await issue(app);
    expect(issueResponse.statusCode).toBe(200);
    const issued = issueResponse.json();
    expect(issued).toMatchObject({
      gateway_id: 'gateway-rack-a-01',
      device_id: deviceId,
      policy_generation: 42,
      protected_networks: ['10.80.0.0/24'],
      protected_dns_servers: ['10.80.0.53'],
    });

    const decodedPayload = JSON.parse(Buffer.from(issued.assertion.split('.')[1], 'base64url').toString('utf8'));
    expect(decodedPayload.client_nonce_sha256).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    expect(decodedPayload.protected_networks).toEqual(['10.80.0.0/24']);
    expect(decodedPayload.protected_dns_servers).toEqual(['10.80.0.53']);
    expect(decodedPayload.client_nonce).toBeUndefined();
    await app.close();
  });

  it('issues and redeems SignedEnvelopeV2 tunnel assertions in GA mode', async () => {
    const app = await buildApp(dependencies(thumbprint, {
      tunnelAssertionSigning: v2TunnelAssertionSigning(),
    }));
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
        ...verifiedCertificateHeaders,
      },
      payload: {
        application_id: protectedApplication.id,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        gateway_id: 'gateway-rack-a-01',
      },
    });
    expect(issueResponse.statusCode).toBe(200);
    const issued = issueResponse.json();
    expect(issued.assertion).toMatch(/^stv2\.[A-Za-z0-9_-]+$/u);
    const envelope = JSON.parse(Buffer.from(issued.assertion.slice('stv2.'.length), 'base64url').toString('utf8')) as {
      context: string;
      generation: number;
      signatures: Array<{ algorithm: string; keyId: string }>;
      payload: Record<string, unknown>;
    };
    expect(envelope.context).toBe('tunnel_assertion');
    expect(envelope.generation).toBe(42);
    expect(envelope.signatures.map((signature) => signature.algorithm).sort()).toEqual(['Ed25519', 'ML-DSA-65']);
    expect(envelope.signatures).toContainEqual(expect.objectContaining({
      algorithm: 'ML-DSA-65',
      keyId: 'tunnel-assertion-ml-dsa-current',
    }));
    expect(envelope.payload.clientNonceSha256).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    expect(envelope.payload.protectedNetworks).toEqual(['10.80.0.0/24']);
    expect(envelope.payload.protectedDnsServers).toEqual(['10.80.0.53']);
    expect(envelope.payload.client_nonce).toBeUndefined();

    const redeemResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemResponse.statusCode).toBe(200);
    expect(redeemResponse.json()).toMatchObject({
      device_id: deviceId,
      gateway_id: 'gateway-rack-a-01',
      tunnel_ip: tunnelIp,
      policy_generation: 42,
      required_policy: { minimum_epoch: 2, application_ip: '10.80.0.20', application_port: 443, dns_ip: '10.80.0.53' },
      status: 'active',
    });
    await app.close();
  });

  it('rejects legacy tunnel assertions in GA acceptance mode', async () => {
    const app = await buildApp(dependencies(thumbprint, {
      tunnelAssertionSigning: v2TunnelAssertionSigning(),
    }));
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: 'a'.repeat(128),
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: randomBytes(32).toString('base64url'),
        tunnel_ip: tunnelIp,
      },
    });
    expect(response.statusCode).toBe(401);
    expect(response.json().error.code).toBe('INVALID_TUNNEL_ASSERTION');
    expect(response.json().error.message).toMatch(/SignedEnvelopeV2 tunnel assertions/u);
    await app.close();
  });

  it('accepts the dedicated broker origin only for assertion issuance', async () => {
    const app = await buildApp(dependencies());
    const issueResponse = await issue(app, true, 'https://broker.example.test');
    expect(issueResponse.statusCode).toBe(200);

    const adminMutation = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/sessions/55555555-5555-4555-8555-555555555555/terminate',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'https://broker.example.test',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
      },
      payload: { reason: 'test' },
    });
    expect(adminMutation.statusCode).toBe(403);
    expect(adminMutation.json().error.code).toBe('INVALID_ORIGIN');
    await app.close();
  });

  it('rejects a second redemption of the same assertion', async () => {
    const app = await buildApp(dependencies());
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
        ...verifiedCertificateHeaders,
      },
      payload: {
        application_id: protectedApplication.id,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        gateway_id: 'gateway-rack-a-01',
      },
    });
    expect(issueResponse.statusCode).toBe(200);
    const issued = issueResponse.json();
    const payload = {
      assertion: issued.assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: tunnelInstanceId,
      client_nonce: clientNonce,
      tunnel_ip: tunnelIp,
    };
    const first = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload,
    });
    const second = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload,
    });
    expect(first.statusCode).toBe(200);
    expect(first.json()).toMatchObject({
      session_id: '55555555-5555-4555-8555-555555555555',
      identity_id: identityId,
      device_id: deviceId,
      application_id: protectedApplication.id,
      gateway_id: 'gateway-rack-a-01',
      tunnel_ip: tunnelIp,
      status: 'active',
      authentication_methods: ['pwd', 'totp'],
      policy_generation: 42,
    });
    expect(second.statusCode).toBe(401);
    expect(second.json().error.code).toBe('TUNNEL_ASSERTION_REJECTED');
    await app.close();
  });

  it('rechecks posture freshness when a gateway redeems an issued assertion', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const clientNonce = randomBytes(32).toString('base64url');
    const issued = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
        ...verifiedCertificateHeaders,
      },
      payload: {
        application_id: protectedApplication.id,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        gateway_id: 'gateway-rack-a-01',
      },
    });
    expect(issued.statusCode).toBe(200);
    deps.testState.setPostureReport(postureReport(
      new Date(Date.now() - 901_000).toISOString(),
    ));

    const redeemed = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.json().assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemed.statusCode).toBe(403);
    expect(redeemed.json().error.code).toBe('DEVICE_POSTURE_REPORT_STALE');
    await app.close();
  });

  it('terminates and audits an active session whose posture becomes stale at heartbeat', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const clientNonce = randomBytes(32).toString('base64url');
    const issued = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
        ...verifiedCertificateHeaders,
      },
      payload: {
        application_id: protectedApplication.id,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        gateway_id: 'gateway-rack-a-01',
      },
    });
    const redeemed = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.json().assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemed.statusCode).toBe(200);
    deps.testState.setPostureReport(postureReport(
      new Date(Date.now() - 901_000).toISOString(),
    ));

    const heartbeat = await app.inject({
      method: 'POST',
      url: `/api/v1/tunnel/sessions/${redeemed.json().session_id}/heartbeat`,
      headers: gatewayHeaders,
    });
    expect(heartbeat.statusCode).toBe(403);
    expect(heartbeat.json().error.code).toBe('DEVICE_POSTURE_REPORT_STALE');
    expect(deps.testState.tunnelSessionTerminationAttempts()).toBe(1);
    expect(deps.testState.auditEvents()).toContainEqual(expect.objectContaining({
      action: 'tunnel.session.posture_revalidate',
      result: 'success',
    }));
    await app.close();
  });

  it('fails closed when stored tunnel session response fields are malformed before broker emission', async () => {
    for (const patch of [
      { id: '55555555-5555-4555-8555-AAAAAAAAAAAA' },
      { assertion_id: 'not-a-uuid' },
      { application_id: 'not-a-uuid' },
      { authentication_methods: ['pwd'] },
      { authentication_methods: ['pwd', 'totp', 'totp'] },
      { mfa_authenticated_at: '2026-07-23T05:00:00Z' },
      { mfa_authenticated_at: new Date(now.getTime() + 1_000).toISOString() },
      { policy_generation: 0 },
      { source_zone: 'managed clients' },
      { tunnel_ip: '10.090.10.21' },
      { version: 0 },
    ] satisfies Partial<TunnelSession>[]) {
      const deps = dependencies();
      deps.testState.setSessionResponsePatch(patch);
      const app = await buildApp(deps);
      const clientNonce = randomBytes(32).toString('base64url');
      const issueResponse = await app.inject({
        method: 'POST',
        url: '/api/v1/tunnel/assertions',
        headers: {
          cookie: 'st_session=test-session-value',
          origin: 'http://localhost:3000',
          'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
          ...verifiedCertificateHeaders,
        },
        payload: {
          application_id: protectedApplication.id,
          tunnel_instance_id: tunnelInstanceId,
          client_nonce: clientNonce,
          gateway_id: 'gateway-rack-a-01',
        },
      });
      expect(issueResponse.statusCode).toBe(200);
      const redeemed = await app.inject({
        method: 'POST',
        url: '/api/v1/tunnel/assertions/redeem',
        headers: gatewayHeaders,
        payload: {
          assertion: issueResponse.json().assertion,
          gateway_id: 'gateway-rack-a-01',
          device_id: deviceId,
          application_id: protectedApplication.id,
          certificate_thumbprint_sha256: thumbprint,
          tunnel_instance_id: tunnelInstanceId,
          client_nonce: clientNonce,
          tunnel_ip: tunnelIp,
        },
      });
      expect(redeemed.statusCode, JSON.stringify(patch)).toBe(500);
      expect(redeemed.json().error.code).toBe('INVALID_TUNNEL_SESSION_RESPONSE');
      await app.close();
    }
  }, malformedSessionResponseTestTimeoutMs);

  it('rejects redemption when the gateway runtime generation no longer matches the assertion generation', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
        ...verifiedCertificateHeaders,
      },
      payload: {
        application_id: protectedApplication.id,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        gateway_id: 'gateway-rack-a-01',
      },
    });
    expect(issueResponse.statusCode).toBe(200);
    deps.testState.setGatewayRuntimeState({
      ...deps.testState.gatewayRuntimeState(),
      policy_generation: 43,
      policy_epoch: 2,
      firewall_generation: 43,
    });
    const redeemed = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issueResponse.json().assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemed.statusCode).toBe(401);
    expect(redeemed.json().error.code).toBe('TUNNEL_ASSERTION_REJECTED');
    await app.close();
  });

  it('materializes a newer signed gateway policy generation after assertion redemption', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const initialPolicy = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(initialPolicy.statusCode).toBe(200);
    expect(initialPolicy.headers.etag).toBe('"st-gateway-policy-1"');
    const initialPayload = JSON.parse(Buffer.from(initialPolicy.json().payload, 'base64url').toString('utf8'));
    expect(initialPayload.tuples).toEqual([]);

    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
        ...verifiedCertificateHeaders,
      },
      payload: {
        application_id: protectedApplication.id,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        gateway_id: 'gateway-rack-a-01',
      },
    });
    expect(issueResponse.statusCode).toBe(200);
    const issued = issueResponse.json();
    const redeemed = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemed.statusCode).toBe(200);

    const updatedPolicy = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': initialPolicy.headers.etag!,
      },
    });
    expect(updatedPolicy.statusCode).toBe(200);
    expect(updatedPolicy.headers.etag).toBe('"st-gateway-policy-2"');
    expect(updatedPolicy.headers['x-st-policy-generation']).toBe('2');
    const updatedPayload = JSON.parse(Buffer.from(updatedPolicy.json().payload, 'base64url').toString('utf8'));
    expect(updatedPayload.tuples).toEqual([
      {
        sourceIp: tunnelIp,
        destinationIp: protectedApplication.vip_address,
        protocol: protectedApplication.listener_protocol,
        destinationPort: protectedApplication.listener_port,
      },
      {
        sourceIp: tunnelIp,
        destinationIp: '10.80.0.53',
        protocol: 'tcp',
        destinationPort: 53,
      },
      {
        sourceIp: tunnelIp,
        destinationIp: '10.80.0.53',
        protocol: 'udp',
        destinationPort: 53,
      },
    ]);
    expect(verifyGatewayPolicyEnvelopeSignature(
      updatedPolicy.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    await app.close();
  });

  it('removes active-session tuples when the authoritative posture report is stale', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    await establishApplicationSession(app);
    deps.testState.setPostureReport(postureReport(
      new Date(Date.now() - 901_000).toISOString(),
    ));

    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(response.statusCode).toBe(200);
    const payload = JSON.parse(Buffer.from(response.json().payload, 'base64url').toString('utf8'));
    expect(payload.tuples).toEqual([]);
    expect(verifyGatewayPolicyEnvelopeSignature(
      response.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    await app.close();
  });

  it('advances signed gateway policy after redemption even when no application tuple is allowed', async () => {
    const deps = dependencies(thumbprint, { includeApplicationAccess: false });
    const app = await buildApp(deps);
    const initialPolicy = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(initialPolicy.statusCode).toBe(200);
    expect(initialPolicy.headers.etag).toBe('"st-gateway-policy-1"');
    const initialPayload = JSON.parse(Buffer.from(initialPolicy.json().payload, 'base64url').toString('utf8'));
    expect(initialPayload.policyEpoch).toBe(1);
    expect(initialPayload.tuples).toEqual([]);

    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
        ...verifiedCertificateHeaders,
      },
      payload: {
        application_id: protectedApplication.id,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        gateway_id: 'gateway-rack-a-01',
      },
    });
    expect(issueResponse.statusCode).toBe(200);
    const redeemed = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issueResponse.json().assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: tunnelIp,
      },
    });
    expect(redeemed.statusCode).toBe(200);

    const updatedPolicy = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': initialPolicy.headers.etag!,
      },
    });
    expect(updatedPolicy.statusCode).toBe(200);
    expect(updatedPolicy.headers.etag).toBe('"st-gateway-policy-2"');
    expect(updatedPolicy.headers['x-st-policy-generation']).toBe('2');
    const updatedPayload = JSON.parse(Buffer.from(updatedPolicy.json().payload, 'base64url').toString('utf8'));
    expect(updatedPayload.policyEpoch).toBe(2);
    expect(updatedPayload.tuples).toEqual([]);
    expect(updatedPolicy.json()).not.toEqual(initialPolicy.json());
    await app.close();
  });

  it('rejects a gateway credential used for another gateway before redemption', async () => {
    const app = await buildApp(dependencies());
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
        ...verifiedCertificateHeaders,
      },
      payload: {
        application_id: protectedApplication.id,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        gateway_id: 'gateway-rack-a-01',
      },
    });
    const issued = issueResponse.json();
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.assertion,
        gateway_id: 'gateway-rack-b-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: '10.90.11.21',
      },
    });
    expect(response.statusCode).toBe(403);
    expect(response.json().error.code).toBe('GATEWAY_BINDING_MISMATCH');
    await app.close();
  });

  it('rejects an address outside the gateway-exclusive pool', async () => {
    const app = await buildApp(dependencies());
    const clientNonce = randomBytes(32).toString('base64url');
    const issueResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions',
      headers: {
        cookie: 'st_session=test-session-value',
        origin: 'http://localhost:3000',
        'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret),
        ...verifiedCertificateHeaders,
      },
      payload: {
        application_id: protectedApplication.id,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        gateway_id: 'gateway-rack-a-01',
      },
    });
    const issued = issueResponse.json();
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/tunnel/assertions/redeem',
      headers: gatewayHeaders,
      payload: {
        assertion: issued.assertion,
        gateway_id: 'gateway-rack-a-01',
        device_id: deviceId,
        application_id: protectedApplication.id,
        certificate_thumbprint_sha256: thumbprint,
        tunnel_instance_id: tunnelInstanceId,
        client_nonce: clientNonce,
        tunnel_ip: '10.91.10.21',
      },
    });
    expect(response.statusCode).toBe(422);
    expect(response.json().error.code).toBe('TUNNEL_IP_OUTSIDE_GATEWAY_POOL');
    await app.close();
  });

  it('publishes and reuses the exact independently signed default-deny gateway snapshot', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    const second = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(first.statusCode).toBe(200);
    expect(first.json()).toEqual(second.json());
    expect(first.json()).toEqual({
      algorithm: 'Ed25519',
      format: 'secure-transmission.gateway-policy.v1',
      keyId: 'firewall-test-key',
      payload: expect.any(String),
      signature: expect.any(String),
    });
    expect(verifyGatewayPolicyEnvelopeSignature(
      first.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    expect(first.headers['x-st-policy-generation']).toBe('1');
    expect(first.headers.etag).toBe('"st-gateway-policy-1"');
    const firstPayload = JSON.parse(Buffer.from(first.json().payload, 'base64url').toString('utf8'));
    expect(firstPayload.policyEpoch).toBe(1);
    expect(Date.parse(firstPayload.expiresAt) - Date.parse(firstPayload.issuedAt)).toBeLessThanOrEqual(60_000);
    expect(first.headers['x-st-policy-expires-at']).toBe(firstPayload.expiresAt);
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(2);
    const unchanged = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': first.headers.etag!,
      },
    });
    expect(unchanged.statusCode).toBe(304);
    expect(unchanged.body).toBe('');
    expect(unchanged.headers.etag).toBe(first.headers.etag);
    expect(unchanged.headers['x-st-policy-generation']).toBe('1');
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(2);

    deps.testState.advanceGatewayPolicyEpoch();
    const changedEpoch = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': first.headers.etag!,
      },
    });
    expect(changedEpoch.statusCode).toBe(200);
    expect(changedEpoch.headers.etag).toBe('"st-gateway-policy-2"');
    expect(changedEpoch.headers['x-st-policy-generation']).toBe('2');
    const changedEpochPayload = JSON.parse(Buffer.from(changedEpoch.json().payload, 'base64url').toString('utf8'));
    expect(changedEpochPayload.policyEpoch).toBe(2);
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(3);

    const staleCondition = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': '"st-gateway-policy-999"',
      },
    });
    expect(staleCondition.statusCode).toBe(200);
    expect(staleCondition.headers.etag).toBe(changedEpoch.headers.etag);

    const malformedCondition = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: {
        ...gatewayHeaders,
        'if-none-match': 'W/"st-gateway-policy-1"',
      },
    });
    expect(malformedCondition.statusCode).toBe(400);
    expect(malformedCondition.json().error.code).toBe('INVALID_IF_NONE_MATCH');
    await app.close();
  });

  it('does not reuse a stored gateway snapshot whose signature no longer verifies', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(first.statusCode).toBe(200);
    expect(first.headers['x-st-policy-generation']).toBe('1');
    expect(verifyGatewayPolicyEnvelopeSignature(
      first.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);

    deps.testState.tamperReusableGatewayPolicyEnvelope();
    const second = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });

    expect(second.statusCode).toBe(200);
    expect(second.headers['x-st-policy-generation']).toBe('2');
    expect(second.json()).not.toEqual(first.json());
    expect(verifyGatewayPolicyEnvelopeSignature(
      second.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(2);
    await app.close();
  });

  it('does not reuse a validly signed stored gateway snapshot whose payload does not match the row', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(first.statusCode).toBe(200);
    expect(first.headers['x-st-policy-generation']).toBe('1');
    expect(verifyGatewayPolicyEnvelopeSignature(
      first.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);

    deps.testState.replaceReusableGatewayPolicyEnvelopeWithSignedTupleMismatch();
    const second = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });

    expect(second.statusCode).toBe(200);
    expect(second.headers['x-st-policy-generation']).toBe('2');
    expect(second.json()).not.toEqual(first.json());
    expect(verifyGatewayPolicyEnvelopeSignature(
      second.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(2);
    await app.close();
  });

  it('does not reuse a validly signed stored gateway snapshot with noncanonical tuple order', async () => {
    const deps = dependencies();
    const sessions: TunnelSession[] = ['10.90.10.22', '10.90.10.21'].map((ip, index) => ({
      id: `aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa${index}`,
      assertion_id: `bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb${index}`,
      identity_id: identityId,
      user_auth_epoch: 7,
      auth_session_id: sessionId,
      device_id: deviceId,
      application_id: protectedApplication.id,
      certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: `cccccccc-cccc-4ccc-8ccc-ccccccccccc${index}`,
      tunnel_ip: ip,
      gateway_id: 'gateway-rack-a-01',
      gateway_service_token_id: serviceTokenId,
      authentication_methods: ['pwd', 'totp'],
      mfa_authenticated_at: now.toISOString(),
      policy_generation: 42,
      source_zone: 'managed_clients',
      status: 'active',
      started_at: now.toISOString(),
      authorization_expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
      lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
      last_heartbeat_at: now.toISOString(),
      ended_at: null,
      termination_reason: null,
      version: 1,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    }));
    deps.store.getGatewayPolicyMaterial = async () => ({
      sessions,
      identities: [identity],
      devices: [device],
      credentials: [credential],
      gateway_tokens: [],
      gateway_runtime_states: [currentGatewayPolicyRuntimeState()],
      applications: [protectedApplication],
      policies: [allowPolicy],
    });
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(first.statusCode).toBe(200);
    expect(first.headers['x-st-policy-generation']).toBe('1');
    const firstPayload = JSON.parse(Buffer.from(first.json().payload, 'base64url').toString('utf8'));
    expect(firstPayload.tuples.map((tuple: GatewayPolicyTuple) => tuple.sourceIp)).toEqual([
      '10.90.10.21',
      '10.90.10.21',
      '10.90.10.21',
      '10.90.10.22',
      '10.90.10.22',
      '10.90.10.22',
    ]);

    deps.testState.replaceReusableGatewayPolicyEnvelopeWithSignedTupleOrderMismatch();
    const second = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });

    expect(second.statusCode).toBe(200);
    expect(second.headers['x-st-policy-generation']).toBe('2');
    expect(second.json()).not.toEqual(first.json());
    expect(verifyGatewayPolicyEnvelopeSignature(
      second.json(),
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    const secondPayload = JSON.parse(Buffer.from(second.json().payload, 'base64url').toString('utf8'));
    expect(secondPayload.tuples.map((tuple: GatewayPolicyTuple) => tuple.sourceIp)).toEqual([
      '10.90.10.21',
      '10.90.10.21',
      '10.90.10.21',
      '10.90.10.22',
      '10.90.10.22',
      '10.90.10.22',
    ]);
    await app.close();
  });

  it('revalidates material when the bounded safety deadline passes', async () => {
    const deps = dependencies();
    const app = await buildApp(deps);
    const first = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(first.statusCode).toBe(200);
    expect(deps.testState.gatewayPolicyMaterialReads()).toBe(1);

    const clock = vi.spyOn(Date, 'now').mockReturnValue(Date.now() + 61_000);
    try {
      const response = await app.inject({
        method: 'GET',
        url: '/api/v1/tunnel/gateway-policy',
        headers: {
          ...gatewayHeaders,
          'if-none-match': first.headers.etag!,
        },
      });
      expect(response.statusCode).toBe(304);
      expect(deps.testState.gatewayPolicyMaterialReads()).toBe(2);
    } finally {
      clock.mockRestore();
      await app.close();
    }
  });

  it('materializes only the session-bound application when the principal is authorized for multiple applications', async () => {
    const deps = dependencies();
    const device: Device = {
      id: deviceId,
      external_id: 'CLIENT-014',
      hostname: 'client-014',
      serial_number: 'SERIAL-014',
      owner_identity_id: identityId,
      device_group: 'Managed-Laptops',
      certificate_serial: '42:A9:91',
      certificate_status: 'valid',
      certificate_not_before: new Date(now.getTime() - 60_000).toISOString(),
      certificate_not_after: new Date(now.getTime() + 86_400_000).toISOString(),
      certificate_revoked_at: null,
      posture_state: 'compliant',
      status: 'active',
      attributes: {},
      last_seen_at: now.toISOString(),
      version: 1,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    };
    const application: Application = {
      id: '77777777-7777-4777-8777-777777777777',
      name: 'Custom listener application',
      fqdn: 'custom-listener.campus.internal',
      business_owner: 'Finance',
      technical_owner: 'Platform',
      criticality: 'high',
      status: 'published',
      vip_address: '10.80.0.20',
      listener_protocol: 'tcp',
      listener_port: 8443,
      backends: [{ name: 'app-a', host: '10.81.0.20', port: 9443, protocol: 'https' }],
      tls_mode: 'reencrypt',
      certificate_profile: 'server_tls',
      logging_profile: 'full',
      metadata: {},
      version: 3,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    };
    const otherAuthorizedApplication: Application = {
      ...application,
      id: '88888888-8888-4888-8888-888888888888',
      name: 'Other authorized application',
      fqdn: 'other-authorized.campus.internal',
      vip_address: '10.80.0.21',
      listener_port: 9443,
    };
    const policyFor = (target: Application): Policy => ({
      id: target.id === application.id
        ? '99999999-9999-4999-8999-999999999999'
        : 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      application_id: target.id,
      name: 'managed-device-allow',
      description: '',
      effect: 'allow',
      priority: 100,
      enabled: true,
      principal_mode: 'SELECTED_IDENTITIES',
      allowed_identity_ids: [identityId],
      allowed_user_groups: [],
      allowed_device_ids: [deviceId],
      allowed_device_groups: [],
      allowed_source_zones: ['managed_clients'],
      required_posture: 'compliant',
      require_mfa: true,
      session_ttl_seconds: 3600,
      conditions: {},
      version: 1,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    });
    const activeSession: TunnelSession = {
      id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      assertion_id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      identity_id: identityId,
      user_auth_epoch: 7,
      auth_session_id: sessionId,
      device_id: deviceId,
      application_id: application.id,
      certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: tunnelInstanceId,
      tunnel_ip: tunnelIp,
      gateway_id: 'gateway-rack-a-01',
      gateway_service_token_id: serviceTokenId,
      authentication_methods: ['pwd', 'totp'],
      mfa_authenticated_at: now.toISOString(),
      policy_generation: 42,
      source_zone: 'managed_clients',
      status: 'active',
      started_at: now.toISOString(),
      authorization_expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
      lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
      last_heartbeat_at: now.toISOString(),
      ended_at: null,
      termination_reason: null,
      version: 1,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    };
    deps.store.getGatewayPolicyMaterial = async () => ({
      sessions: [activeSession],
      identities: [identity],
      devices: [device],
      credentials: [credential],
      gateway_tokens: [{
        id: serviceTokenId,
        name: 'gateway-a',
        roles: [],
        permissions: ['tunnel:policy'],
        gateway_id: 'gateway-rack-a-01',
        mtls_certificate_thumbprint_sha256: thumbprint,
        expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
        last_used_at: null,
        revoked_at: null,
        created_by: identityId,
        created_at: now.toISOString(),
      }],
      gateway_runtime_states: [currentGatewayPolicyRuntimeState()],
      applications: [application, otherAuthorizedApplication],
      policies: [policyFor(application), policyFor(otherAuthorizedApplication)],
    });
    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });
    expect(response.statusCode).toBe(200);
    const snapshot = response.json();
    const payload = JSON.parse(Buffer.from(snapshot.payload, 'base64url').toString('utf8'));
    expect(payload.policyEpoch).toBe(1);
    expect(payload.tuples).toEqual([
      {
        sourceIp: tunnelIp,
        destinationIp: application.vip_address,
        protocol: 'tcp',
        destinationPort: 8443,
      },
      {
        sourceIp: tunnelIp,
        destinationIp: '10.80.0.53',
        protocol: 'tcp',
        destinationPort: 53,
      },
      {
        sourceIp: tunnelIp,
        destinationIp: '10.80.0.53',
        protocol: 'udp',
        destinationPort: 53,
      },
    ]);
    await app.close();
  });

  it('materializes and signs 300 active sessions into exact gateway firewall tuples', async () => {
    const deps = dependencies();
    const application: Application = {
      id: '77777777-7777-4777-8777-777777777777',
      name: '300-session application',
      fqdn: 'capacity-app.campus.internal',
      business_owner: 'Finance',
      technical_owner: 'Platform',
      criticality: 'high',
      status: 'published',
      vip_address: '10.80.0.20',
      listener_protocol: 'tcp',
      listener_port: 8443,
      backends: [{ name: 'app-a', host: '10.81.0.20', port: 9443, protocol: 'https' }],
      tls_mode: 'reencrypt',
      certificate_profile: 'server_tls',
      logging_profile: 'full',
      metadata: {},
      version: 3,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    };
    const policy: Policy = {
      id: '99999999-9999-4999-8999-999999999999',
      application_id: application.id,
      name: 'managed-device-allow',
      description: '',
      effect: 'allow',
      priority: 100,
      enabled: true,
      principal_mode: 'SELECTED_IDENTITIES',
      allowed_identity_ids: [identityId],
      allowed_user_groups: [],
      allowed_device_ids: [deviceId],
      allowed_device_groups: [],
      allowed_source_zones: ['managed_clients'],
      required_posture: 'compliant',
      require_mfa: true,
      session_ttl_seconds: 3600,
      conditions: {},
      version: 1,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    };
    const deterministicUuid = (index: number, firstGroup: string) => {
      const hex = index.toString(16).padStart(12, '0');
      return `${firstGroup}-${hex.slice(0, 4)}-4${hex.slice(4, 7)}-8${hex.slice(7, 10)}-${hex}`;
    };
    const sourceIpFor = (index: number) => {
      const hostOrdinal = index + 2;
      const thirdOctet = 10 + Math.floor((hostOrdinal - 1) / 254);
      const fourthOctet = ((hostOrdinal - 1) % 254) + 1;
      return `10.90.${thirdOctet}.${fourthOctet}`;
    };
    const sessions: TunnelSession[] = Array.from({ length: 300 }, (_, index) => ({
      id: deterministicUuid(index + 1, 'bbbbbbbb'),
      assertion_id: deterministicUuid(index + 1, 'cccccccc'),
      identity_id: identityId,
      user_auth_epoch: 7,
      auth_session_id: sessionId,
      device_id: deviceId,
      application_id: application.id,
      certificate_thumbprint_sha256: thumbprint,
      tunnel_instance_id: deterministicUuid(index + 1, 'dddddddd'),
      tunnel_ip: sourceIpFor(index),
      gateway_id: 'gateway-rack-a-01',
      gateway_service_token_id: serviceTokenId,
      authentication_methods: ['pwd', 'totp'],
      mfa_authenticated_at: now.toISOString(),
      policy_generation: 42,
      source_zone: 'managed_clients',
      status: 'active',
      started_at: now.toISOString(),
      authorization_expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
      lease_expires_at: new Date(now.getTime() + 180_000).toISOString(),
      last_heartbeat_at: now.toISOString(),
      ended_at: null,
      termination_reason: null,
      version: 1,
      created_at: now.toISOString(),
      updated_at: now.toISOString(),
    }));
    deps.store.getGatewayPolicyMaterial = async () => ({
      sessions,
      identities: [identity],
      devices: [device],
      credentials: [credential],
      gateway_tokens: [{
        id: serviceTokenId,
        name: 'gateway-a',
        roles: [],
        permissions: ['tunnel:policy'],
        gateway_id: 'gateway-rack-a-01',
        mtls_certificate_thumbprint_sha256: thumbprint,
        expires_at: new Date(now.getTime() + 3_600_000).toISOString(),
        last_used_at: null,
        revoked_at: null,
        created_by: identityId,
        created_at: now.toISOString(),
      }],
      gateway_runtime_states: [currentGatewayPolicyRuntimeState()],
      applications: [application],
      policies: [policy],
    });

    const app = await buildApp(deps);
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/tunnel/gateway-policy',
      headers: gatewayHeaders,
    });

    expect(response.statusCode).toBe(200);
    expect(response.headers['x-st-policy-generation']).toBe('1');
    const snapshot = response.json();
    expect(verifyGatewayPolicyEnvelopeSignature(
      snapshot,
      deps.config.tunnelBroker!.firewallSigning.publicKeyPem,
    )).toBe(true);
    const payload = JSON.parse(Buffer.from(snapshot.payload, 'base64url').toString('utf8'));
    expect(payload.policyEpoch).toBe(1);
    expect(payload.tuples).toHaveLength(900);
    expect(new Set(payload.tuples.map((tuple: GatewayPolicyTuple) => tuple.sourceIp)).size).toBe(300);
    expect(payload.tuples).toContainEqual({
      sourceIp: '10.90.10.2',
      destinationIp: application.vip_address,
      protocol: 'tcp',
      destinationPort: 8443,
    });
    expect(payload.tuples).toContainEqual({
      sourceIp: '10.90.11.47',
      destinationIp: application.vip_address,
      protocol: 'tcp',
      destinationPort: 8443,
    });
    expect(payload.tuples.filter((tuple: GatewayPolicyTuple) =>
      tuple.destinationIp === application.vip_address &&
      tuple.protocol === 'tcp' &&
      tuple.destinationPort === 8443,
    )).toHaveLength(300);
    expect(payload.tuples.filter((tuple: GatewayPolicyTuple) =>
      tuple.destinationIp === '10.80.0.53' &&
      tuple.protocol === 'tcp' &&
      tuple.destinationPort === 53,
    )).toHaveLength(300);
    expect(payload.tuples.filter((tuple: GatewayPolicyTuple) =>
      tuple.destinationIp === '10.80.0.53' &&
      tuple.protocol === 'udp' &&
      tuple.destinationPort === 53,
    )).toHaveLength(300);
    await app.close();
  });
});
