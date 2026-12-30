import { isIP } from 'node:net';
import { isAbsolute } from 'node:path';
import { DNS, SHA256, UUID, exactKeys, httpsUrl, parseJson, readProtected, requireCondition } from './security.mjs';

export function validateConfig(config) {
  const required = ['schemaVersion', 'platform', 'acceptanceMode', 'deviceId', 'deviceDnsName', 'stateDirectory', 'brokerOrigin', 'enrollmentOrigin', 'caPath', 'deviceCaPath', 'oidc', 'gateways', 'controlEndpoints', 'dns', 'tunnelInterface', 'assertionTrust', 'installationBindingSha256'];
  exactKeys(config, [...required, 'nativeHelperPath', 'appleTeamIdentifier', 'tlsHosts', 'bootstrapDnsServers', 'native', 'monitorIntervalMs', 'requestTimeoutMs', 'leaseSeconds'], required);
  requireCondition(config.schemaVersion === 1 && ['linux', 'macos'].includes(config.platform) && typeof config.acceptanceMode === 'boolean', 'CONFIG_INVALID', 'Unsupported platform or configuration version.');
  requireCondition(UUID.test(config.deviceId) && DNS.test(config.deviceDnsName) && SHA256.test(config.installationBindingSha256), 'CONFIG_INVALID', 'Device identity or installation binding is invalid.');
  for (const key of ['stateDirectory', 'caPath', 'deviceCaPath']) requireCondition(typeof config[key] === 'string' && isAbsolute(config[key]), 'CONFIG_INVALID', 'Commission absolute configuration and state paths.');
  httpsUrl(config.brokerOrigin, { originOnly: true }); httpsUrl(config.enrollmentOrigin, { originOnly: true });
  exactKeys(config.oidc, ['issuer', 'clientId', 'idTokenAudience', 'accessTokenAudience', 'authorizationEndpoint', 'tokenEndpoint', 'jwksUri', 'callbackPort', 'scope', 'mfaMethods', 'maximumMfaAgeSeconds']);
  for (const field of ['issuer', 'authorizationEndpoint', 'tokenEndpoint', 'jwksUri']) httpsUrl(config.oidc[field]);
  requireCondition(typeof config.oidc.clientId === 'string' && /^[A-Za-z0-9._:-]{1,128}$/u.test(config.oidc.clientId)
    && [config.oidc.idTokenAudience, config.oidc.accessTokenAudience].every((value) => typeof value === 'string' && value.length > 0 && value.length <= 256)
    && Number.isInteger(config.oidc.callbackPort) && config.oidc.callbackPort >= 1024 && config.oidc.callbackPort <= 65535
    && typeof config.oidc.scope === 'string' && config.oidc.scope.split(' ').includes('openid') && /^[A-Za-z0-9._: -]{6,256}$/u.test(config.oidc.scope)
    && Array.isArray(config.oidc.mfaMethods) && config.oidc.mfaMethods.length > 0 && config.oidc.mfaMethods.every((method) => ['otp', 'totp', 'webauthn', 'smartcard'].includes(method))
    && Number.isInteger(config.oidc.maximumMfaAgeSeconds) && config.oidc.maximumMfaAgeSeconds >= 1 && config.oidc.maximumMfaAgeSeconds <= 28800,
  'CONFIG_INVALID', 'OIDC client, callback, audiences or MFA policy is invalid.');
  requireCondition(Array.isArray(config.gateways) && config.gateways.length >= 1 && config.gateways.length <= 32, 'CONFIG_INVALID', 'Commission at least one gateway.');
  const gatewayIds = new Set(); const addresses = new Set();
  for (const gateway of config.gateways) {
    exactKeys(gateway, ['id', 'address', 'port', 'remoteIdentity', 'admissionOrigin']); httpsUrl(gateway.admissionOrigin, { originOnly: true });
    requireCondition(/^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/u.test(gateway.id) && isIP(gateway.address) === 4 && gateway.port === 500 && DNS.test(gateway.remoteIdentity)
      && !gatewayIds.has(gateway.id) && !addresses.has(gateway.address), 'CONFIG_INVALID', 'Gateway endpoints must be unique fixed IPv4/IKEv2 bindings.');
    gatewayIds.add(gateway.id); addresses.add(gateway.address);
  }
  requireCondition(Array.isArray(config.controlEndpoints) && config.controlEndpoints.length >= 1 && config.controlEndpoints.length <= 32
    && config.controlEndpoints.every((endpoint) => isIP(endpoint.address) === 4 && Number.isInteger(endpoint.port) && endpoint.port >= 1 && endpoint.port <= 65535), 'CONFIG_INVALID', 'Control endpoints must be exact IPv4/port tuples.');
  exactKeys(config.dns, ['servers', 'domains']);
  requireCondition(Array.isArray(config.dns.servers) && config.dns.servers.length >= 1 && config.dns.servers.length <= 4 && config.dns.servers.every((server) => isIP(server) === 4)
    && Array.isArray(config.dns.domains) && config.dns.domains.length >= 1 && config.dns.domains.length <= 16 && config.dns.domains.every((domain) => DNS.test(domain)), 'CONFIG_INVALID', 'Protected DNS is invalid.');
  requireCondition((config.bootstrapDnsServers ?? []).every((address) => isIP(address) === 4), 'CONFIG_INVALID', 'Bootstrap DNS must use exact IPv4 servers.');
  requireCondition(config.platform === 'linux' ? /^st[a-z0-9]{1,12}$/u.test(config.tunnelInterface) : /^(?:auto|utun[0-9]{1,4})$/u.test(config.tunnelInterface), 'CONFIG_INVALID', 'Commission a dedicated platform tunnel interface.');
  if (config.platform === 'macos') requireCondition(typeof config.nativeHelperPath === 'string' && isAbsolute(config.nativeHelperPath), 'CONFIG_INVALID', 'Commission the signed native macOS helper.');
  if (config.platform === 'macos') requireCondition(Object.keys(config.tlsHosts ?? {}).length === 0, 'CONFIG_INVALID', 'macOS HTTPS uses commissioned OS DNS/hosts; Node TLS address overrides are Linux-only.');
  if (config.appleTeamIdentifier !== undefined) requireCondition(/^[A-Z0-9]{10}$/u.test(config.appleTeamIdentifier), 'CONFIG_INVALID', 'Apple publisher team identifier is invalid.');
  if (config.platform === 'linux') requireCondition(Number.isInteger(config.native?.userUid) && config.native.userUid > 0 && Number.isInteger(config.native?.resolverUid) && config.native.resolverUid > 0, 'CONFIG_INVALID', 'Commission the actual desktop and systemd-resolved numeric UIDs.');
  requireCondition(Object.entries(config.native ?? {}).every(([key, value]) => ['userUid', 'resolverUid', 'xfrmInterfaceId', 'viciSocketPath'].includes(key)
    && (typeof value === 'string' || Number.isInteger(value))), 'CONFIG_INVALID', 'Unsupported native adapter configuration.');
  exactKeys(config.assertionTrust, ['mode', 'ed25519KeyId', 'ed25519PublicKeyPath', 'mlDsa65KeyId', 'mlDsa65PublicKeyPath'], ['mode', 'ed25519KeyId', 'ed25519PublicKeyPath']);
  requireCondition(['migration', 'ga'].includes(config.assertionTrust.mode) && /^[A-Za-z0-9._:-]{1,128}$/u.test(config.assertionTrust.ed25519KeyId)
    && isAbsolute(config.assertionTrust.ed25519PublicKeyPath), 'CONFIG_INVALID', 'Commission assertion signer trust.');
  if (config.assertionTrust.mode === 'ga') requireCondition(typeof config.assertionTrust.mlDsa65KeyId === 'string' && isAbsolute(config.assertionTrust.mlDsa65PublicKeyPath ?? ''), 'CONFIG_INVALID', 'GA assertions require the pinned ML-DSA-65 verifier key.');
  for (const [hostname, address] of Object.entries(config.tlsHosts ?? {})) requireCondition(DNS.test(hostname) && isIP(address) === 4, 'CONFIG_INVALID', 'TLS host mappings must be exact DNS-to-IPv4 bindings.');
  const result = structuredClone(config);
  result.monitorIntervalMs ??= 2000; result.requestTimeoutMs ??= 5000; result.leaseSeconds ??= 10;
  requireCondition(Number.isInteger(result.monitorIntervalMs) && result.monitorIntervalMs >= 500 && result.monitorIntervalMs <= 5000
    && Number.isInteger(result.requestTimeoutMs) && result.requestTimeoutMs >= 1000 && result.requestTimeoutMs <= 10000
    && Number.isInteger(result.leaseSeconds) && result.leaseSeconds >= 5 && result.leaseSeconds <= 15
    && result.monitorIntervalMs < result.leaseSeconds * 1000, 'CONFIG_INVALID', 'Monitoring and lease bounds are invalid.');
  return result;
}
export async function loadConfig(path) { return validateConfig(parseJson(await readProtected(path, { secret: true }))); }
export function allowedOrigins(config) {
  return [...new Set([config.brokerOrigin, config.enrollmentOrigin, config.oidc.issuer, config.oidc.authorizationEndpoint,
    config.oidc.tokenEndpoint, config.oidc.jwksUri, ...config.gateways.map((gateway) => gateway.admissionOrigin)].map((url) => httpsUrl(url).origin))];
}
