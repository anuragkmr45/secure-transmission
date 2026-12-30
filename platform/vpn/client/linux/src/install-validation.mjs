import { isIP } from 'node:net';
import { validateConfig } from '../../portable/src/config.mjs';
import { exactKeys, requireCondition } from '../../portable/src/security.mjs';
import { validateLinuxPlan } from './platform.mjs';

export function bootstrapFromLinuxConfig(configuration) {
  const config = validateConfig(configuration);
  requireCondition(config.platform === 'linux' && config.acceptanceMode === true
    && config.stateDirectory === '/var/lib/secure-transmission/client', 'LINUX_INSTALL_CONFIG_INVALID',
  'This Linux service package requires its acceptance profile and commissioned canonical state directory.');
  const gateway = config.gateways[0];
  return { schemaVersion: 1, deviceId: config.deviceId,
    gateway: { id: gateway.id, address: gateway.address, port: gateway.port, remoteIdentity: gateway.remoteIdentity },
    applications: [], controlEndpoints: config.controlEndpoints, dns: config.dns,
    bootstrapDnsServers: config.bootstrapDnsServers ?? [], tunnelInterface: config.tunnelInterface,
    profile: 'classical-ikev2', acceptanceMode: true, userUid: config.native.userUid,
    resolverUid: config.native.resolverUid, xfrmInterfaceId: config.native.xfrmInterfaceId ?? 4242,
    viciSocketPath: config.native.viciSocketPath ?? '/run/charon/charon.vici' };
}

export function validateLinuxInstallInputs(configuration, bootstrap) {
  const expected = bootstrapFromLinuxConfig(configuration);
  exactKeys(bootstrap, Object.keys(expected));
  validateLinuxPlan(bootstrap, Date.now(), { bootstrap: true });
  requireCondition(bootstrap.applications.length === 0, 'LINUX_INSTALL_BASELINE_INVALID', 'The boot baseline must contain no application permissions.');
  const equal = (left, right) => {
    if (Array.isArray(left)) return Array.isArray(right) && left.length === right.length && left.every((entry, index) => equal(entry, right[index]));
    if (left && typeof left === 'object') return right && typeof right === 'object' && Object.keys(left).length === Object.keys(right).length && Object.keys(left).every((key) => equal(left[key], right[key]));
    return left === right;
  };
  requireCondition(equal(expected, bootstrap), 'LINUX_INSTALL_SCOPE_MISMATCH', 'The boot baseline device, gateway, controls, DNS, interface and native identities must exactly match the portable configuration.');
  const destinations = [configuration.brokerOrigin, configuration.enrollmentOrigin,
    configuration.oidc.authorizationEndpoint, configuration.oidc.tokenEndpoint, configuration.oidc.jwksUri,
    ...configuration.gateways.map((gateway) => gateway.admissionOrigin)];
  for (const value of destinations) {
    const url = new URL(value);
    const address = isIP(url.hostname) === 4 ? url.hostname : configuration.tlsHosts?.[url.hostname];
    requireCondition(address && configuration.controlEndpoints.some((endpoint) => endpoint.address === address && endpoint.port === Number(url.port || 443)),
      'LINUX_INSTALL_CONTROL_UNREACHABLE', 'Every HTTPS dependency requires a pinned IPv4 address and an exact bootstrap control permit.');
  }
  return { valid: true, platform: 'linux', deviceId: expected.deviceId, stateDirectory: configuration.stateDirectory };
}
