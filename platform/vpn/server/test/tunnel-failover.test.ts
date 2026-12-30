import 'reflect-metadata';
import { randomBytes, webcrypto, X509Certificate } from 'node:crypto';
import { X509CertificateGenerator } from '@peculiar/x509';
import { expect, it, vi } from 'vitest';
import { buildApp } from '../src/app.js';
import { deriveCsrfToken, hashOpaqueToken } from '../src/auth/crypto.js';
import { parseIpv4Cidr } from '../src/domain/ipv4-cidr.js';
import {
  currentGatewayPolicyRuntimeState, dependencies, deviceId, protectedApplication,
  sessionId, sessionSecret, thumbprint, tunnelInstanceId, v2TunnelAssertionSigning, verifiedCertificateHeaders,
} from './tunnel-harness.js';

it('rejects a valid A grant at authenticated B and requires a fresh one-use B assertion', async () => {
  const deps = dependencies(thumbprint, { tunnelAssertionSigning: v2TunnelAssertionSigning() });
  const a = 'gateway-rack-a-01';
  const b = 'gateway-rack-b-02';
  const broker = deps.config.tunnelBroker!;
  broker.gatewayIds.push(b);
  broker.gatewayEndpoints = [...broker.gatewayEndpoints, { gatewayId: b, protocol: 'ikev2', host: '192.0.2.11', port: 500 }];
  broker.gatewayPools = { ...broker.gatewayPools, [b]: parseIpv4Cidr('10.90.11.0/24') };
  // Hold protected infrastructure constant to isolate audience binding.
  broker.gatewayProtectedNetworks = { ...broker.gatewayProtectedNetworks, [b]: broker.gatewayProtectedNetworks[a]! };
  broker.gatewayProtectedDnsServers = { ...broker.gatewayProtectedDnsServers, [b]: broker.gatewayProtectedDnsServers[a]! };
  const algorithm = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
  const certificate = await X509CertificateGenerator.createSelfSigned({
    name: 'CN=Gateway B', keys: await webcrypto.subtle.generateKey(algorithm, false, ['sign', 'verify']),
    signingAlgorithm: algorithm, notBefore: new Date(Date.now() - 1000), notAfter: new Date(Date.now() + 60000),
  });
  const pem = certificate.toString('pem');
  const token = randomBytes(32).toString('base64url');
  const principal = {
    ...(await deps.store.findServiceTokenByHash('fixture'))!,
    id: '64444444-4444-4444-8444-444444444444', gateway_id: b, name: 'gateway-b',
    mtls_certificate_thumbprint_sha256: new X509Certificate(pem).fingerprint256.replaceAll(':', '').toLowerCase(),
  };
  deps.store.findServiceTokenByHash = async hash => hash === hashOpaqueToken(token, sessionSecret) ? principal : null;
  const commit = vi.spyOn(deps.store, 'redeemTunnelAssertionAndCreateSession');
  const app = await buildApp(deps);
  const issue = (gateway_id: string, client_nonce: string) => app.inject({
    method: 'POST', url: '/api/v1/tunnel/assertions',
    headers: {
      cookie: 'st_session=test-session-value', origin: 'http://localhost:3000',
      'x-csrf-token': deriveCsrfToken(sessionId, sessionSecret), ...verifiedCertificateHeaders,
    },
    payload: { application_id: protectedApplication.id, tunnel_instance_id: tunnelInstanceId, client_nonce, gateway_id },
  });
  const redeemB = (assertion: string, client_nonce: string) => app.inject({
    method: 'POST', url: '/api/v1/tunnel/assertions/redeem',
    headers: { authorization: 'Bearer ' + token, 'x-st-client-cert-verified': 'SUCCESS', 'x-st-client-cert': encodeURIComponent(pem) },
    payload: { assertion, client_nonce, gateway_id: b, device_id: deviceId, application_id: protectedApplication.id,
      certificate_thumbprint_sha256: thumbprint, tunnel_instance_id: tunnelInstanceId, tunnel_ip: '10.90.11.21' },
  });
  try {
    const nonceA = randomBytes(32).toString('base64url');
    const issuedA = await issue(a, nonceA);
    expect(issuedA.statusCode).toBe(200);
    deps.testState.setGatewayRuntimeState({ ...currentGatewayPolicyRuntimeState(), gateway_id: b, service_token_id: principal.id });
    const unavailable = await issue(a, nonceA);
    expect(unavailable.statusCode).toBe(503);
    expect(unavailable.json().error.code).toBe('GATEWAY_NOT_ACCEPTING');
    const wrong = await redeemB(issuedA.json().assertion, nonceA);
    expect(wrong.statusCode).toBe(401);
    expect(wrong.json().error.code).toBe('TUNNEL_ASSERTION_BINDING_MISMATCH');
    expect(commit).not.toHaveBeenCalled();
    const nonceB = randomBytes(32).toString('base64url');
    const issuedB = await issue(b, nonceB);
    expect(issuedB.statusCode).toBe(200);
    const accepted = await redeemB(issuedB.json().assertion, nonceB);
    expect(accepted.statusCode).toBe(200);
    expect(accepted.json()).toMatchObject({ gateway_id: b, tunnel_ip: '10.90.11.21', status: 'active' });
    const replay = await redeemB(issuedB.json().assertion, nonceB);
    expect(replay.statusCode).toBe(401);
    expect(replay.json().error.code).toBe('TUNNEL_ASSERTION_REJECTED');
  } finally {
    await app.close();
  }
}, 15000);
