import { createPublicKey, verify } from 'node:crypto';
import { canonicalJson, verifySignedEnvelopeV2 } from '../../../shared/signed-envelope-v2.mjs';
import { verifyCompactJwt } from './oidc.mjs';
import { base64url, parseJson, readProtected, requireCondition, sha256, UUID } from './security.mjs';

export async function verifyAssertion(response, binding, trust, nowMs = Date.now()) {
  requireCondition(response && typeof response.assertion === 'string' && Buffer.byteLength(response.assertion) <= 32768, 'ASSERTION_INVALID', 'Broker assertion is invalid or too large.');
  const publicKeyPem = trust.publicKeyPem ?? await readProtected(trust.ed25519PublicKeyPath);
  let normalized;
  if (response.assertion.startsWith('stv2.')) {
    const bytes = base64url(response.assertion.slice(5), 128, 32768);
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); const envelope = parseJson(text);
    requireCondition(canonicalJson(envelope) === text, 'ASSERTION_INVALID', 'Version 2 assertion is not canonical.');
    const mlDsaKey = createPublicKey(trust.mlDsa65PublicKeyPem ?? await readProtected(trust.mlDsa65PublicKeyPath));
    requireCondition(mlDsaKey.asymmetricKeyType === 'ml-dsa-65', 'ASSERTION_VERIFIER_UNAVAILABLE', 'A supported ML-DSA-65 verifier is required.');
    const verified = verifySignedEnvelopeV2(envelope, { expectedContext: 'tunnel_assertion',
      ed25519Keys: [{ keyId: trust.ed25519KeyId, publicKeyPem }], acceptedMlDsa65KeyIds: [trust.mlDsa65KeyId],
      mlDsa65Provider: { verify: ({ signingMaterial, signature }) => verify(null, signingMaterial, mlDsaKey, base64url(signature)) } });
    const payload = verified.envelope.payload;
    normalized = { assertionId: payload.assertionId, userId: payload.userId, deviceId: payload.deviceId,
      applicationId: payload.applicationId, gatewayId: payload.gatewayId, tunnelInstanceId: payload.tunnelInstanceId,
      thumbprint: payload.certificateThumbprintSha256, nonceHash: payload.clientNonceSha256,
      generation: payload.policyGeneration, issuedAt: Date.parse(payload.issuedAt), notBefore: Date.parse(payload.notBefore),
      expiresAt: Date.parse(payload.expiresAt), networks: payload.protectedNetworks, dns: payload.protectedDnsServers,
      issuer: payload.issuer };
    requireCondition(payload.schemaVersion === 1 && verified.envelope.generation === payload.policyGeneration, 'ASSERTION_INVALID', 'Version 2 assertion schema/generation is inconsistent.');
  } else {
    requireCondition(trust.mode === 'migration', 'ASSERTION_DOWNGRADE_REJECTED', 'A classical-only assertion is forbidden by the commissioned signing profile.');
    const { claims } = verifyCompactJwt(response.assertion, { algorithms: ['EdDSA'], expectedType: 'st+tunnel-assertion', keys: [{ keyId: trust.ed25519KeyId, publicKeyPem }] });
    normalized = { assertionId: claims.jti, userId: claims.sub, deviceId: claims.device_id, applicationId: claims.application_id,
      gatewayId: claims.aud, tunnelInstanceId: claims.tunnel_instance_id, thumbprint: claims.certificate_thumbprint_sha256,
      nonceHash: claims.client_nonce_sha256, generation: claims.policy_generation,
      issuedAt: claims.iat * 1000, notBefore: claims.nbf * 1000, expiresAt: claims.exp * 1000,
      networks: claims.protected_networks, dns: claims.protected_dns_servers, issuer: claims.iss };
    requireCondition([claims.iat, claims.nbf, claims.exp].every(Number.isSafeInteger), 'ASSERTION_TIME_REJECTED', 'Assertion timestamps are invalid.');
  }
  requireCondition(normalized.issuer === 'secure-transmission-session-broker' && UUID.test(normalized.assertionId)
    && normalized.assertionId === response.assertion_id && normalized.userId === binding.userId
    && normalized.deviceId === binding.deviceId && normalized.applicationId === binding.applicationId
    && normalized.gatewayId === binding.gatewayId && normalized.tunnelInstanceId === binding.tunnelInstanceId
    && normalized.thumbprint === binding.certificateThumbprintSha256
    && normalized.nonceHash === Buffer.from(sha256(base64url(binding.clientNonce, 32, 128)), 'hex').toString('base64url')
    && normalized.deviceId === response.device_id && normalized.applicationId === response.application_id && normalized.gatewayId === response.gateway_id,
  'ASSERTION_BINDING_REJECTED', 'Broker assertion does not match the exact user/device/application/gateway attempt.');
  requireCondition(Number.isSafeInteger(normalized.generation) && normalized.generation >= binding.minimumGeneration
    && normalized.generation === response.policy_generation, 'ASSERTION_ROLLBACK_REJECTED', 'Assertion policy generation is stale or inconsistent.');
  requireCondition([normalized.issuedAt, normalized.notBefore, normalized.expiresAt].every(Number.isFinite)
    && normalized.issuedAt <= nowMs + 5000 && normalized.notBefore <= nowMs + 5000 && normalized.expiresAt > nowMs
    && normalized.expiresAt > normalized.issuedAt && normalized.expiresAt - normalized.issuedAt <= 120000
    && Date.parse(response.expires_at) === normalized.expiresAt, 'ASSERTION_TIME_REJECTED', 'Broker assertion lifetime is invalid.');
  requireCondition(Array.isArray(normalized.networks) && normalized.networks.length === 1 && typeof normalized.networks[0] === 'string'
    && Array.isArray(normalized.dns) && normalized.dns.length === 1 && binding.dnsServers.length === 1
    && normalized.dns[0] === binding.dnsServers[0] && JSON.stringify(response.protected_networks) === JSON.stringify(normalized.networks)
    && JSON.stringify(response.protected_dns_servers) === JSON.stringify(normalized.dns), 'ASSERTION_INFRASTRUCTURE_REJECTED', 'Assertion protected infrastructure differs from commissioned values.');
  return normalized;
}
