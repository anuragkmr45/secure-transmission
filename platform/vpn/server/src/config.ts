import { X509Certificate, createPrivateKey, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { resolve } from 'node:path';
import {
  loadDatabaseSslConfiguration,
  type DatabaseSslConfiguration,
} from './database-tls.js';
import {
  isUsableIpv4HostInCidr,
  ipv4CidrsOverlap,
  parseIpv4Cidr,
  type Ipv4Cidr,
} from './domain/ipv4-cidr.js';
import type {
  DeviceBootstrapAuthorizationConfiguration,
} from './domain/device-bootstrap-authorization.js';
import type { ExternalApplicationRuntimeRequirements } from './domain/external-application-runtime.js';

export interface TunnelGatewayEndpoint {
  gatewayId: string;
  protocol: 'ikev2' | 'udp' | 'tcp';
  host: string;
  port: number;
}

export interface AppConfig {
  env: 'development' | 'test' | 'production';
  host: string;
  port: number;
  logLevel: string;
  demoBootstrapEnabled?: boolean;
  demoLanCidr?: Ipv4Cidr;
  demoSharedNatSourceIp?: string;
  demoClientDownloadRoot?: string;
  demoOidcProvider?: {
    issuer: string;
    clientId: string;
    accessTokenAudience: string;
    redirectUris: string[];
    signing: { privateKeyPem: string; publicKeyPem: string; keyId: string };
  };
  trustProxy: false | number | string[];
  cookieSecure: boolean;
  sessionTtlSeconds: number;
  sessionSecret: string;
  fieldEncryptionKey: string;
  migrationsDir: string;
  publicBaseUrl: URL;
  adminPortalBaseUrl?: URL;
  policySigning: {
    privateKeyPem: string;
    publicKeyPem: string;
    keyId: string;
  } | null;
  releaseArtifactSigning:
    | { format: 'legacy' }
    | { format: 'v2'; mlDsa65KeyId: string; mlDsa65ProviderCommand: string };
  oidcSessionBridge?: {
    issuer: string;
    idTokenAudience: string;
    accessTokenAudience: string;
    jwks: unknown;
    mfaMethods: string[];
    securityEpochClaim: string;
    maxMfaAgeSeconds: number;
    clockToleranceSeconds: number;
    adminDeviceBinding: {
      requiredForAdminSessions: boolean;
      claimName: string;
      allowedDeviceIds: string[];
    };
  } | null;
  tunnelBroker?: {
    signing: {
      privateKeyPem: string;
      publicKeyPem: string;
      keyId: string;
    };
    tunnelAssertionSigning:
      | { format: 'legacy'; acceptanceMode: 'migration' }
      | {
        format: 'v2';
        acceptanceMode: 'migration' | 'ga';
        mlDsa65KeyId: string;
        acceptedMlDsa65KeyIds: readonly string[];
        mlDsa65ProviderCommand: string;
      };
    firewallSigning: {
      privateKeyPem: string;
      publicKeyPem: string;
      keyId: string;
    };
    gatewayIds: string[];
    gatewayPools: Readonly<Record<string, Ipv4Cidr>>;
    gatewayProtectedNetworks: Readonly<Record<string, Ipv4Cidr>>;
    gatewayProtectedDnsServers: Readonly<Record<string, string>>;
    gatewayEndpoints: readonly TunnelGatewayEndpoint[];
    gatewayRuntimeHeartbeatTtlSeconds: number;
    gatewayMaximumSessions: number;
    sourceZone: string;
    publicOrigin: URL;
    trustMtlsProxyHeaders: boolean;
    mtlsProxyCidrs: string[];
    sessionTtlSeconds: number;
    heartbeatLeaseSeconds: number;
    firewallSnapshotTtlSeconds: number;
    /** Server-receipt age allowed for certificate-bound endpoint posture. */
    devicePostureMaxAgeSeconds?: number;
  } | null;
  deviceCertificateAuthority?: {
    certificatePem: string;
    privateKeyPem: string;
    keyId: string;
    issuerCertificatesPem: string[];
    leafValidityDays: number;
    crlValidityHours: number;
    allowUnattestedDemoIssuance: boolean;
    attestationVerifier: {
      verifier: 'ra-signed-verdict-v1';
      publicKeyPem: string;
      keyId: string;
      maxStatementAgeSeconds: number;
      maxClockSkewSeconds: number;
    } | null;
  } | null;
  deviceCertificateBootstrapAuthorization?:
    DeviceBootstrapAuthorizationConfiguration | null;
  externalApplicationRuntime?: ExternalApplicationRuntimeRequirements;
  database: {
    connectionString?: string;
    host?: string;
    port?: number;
    database?: string;
    user?: string;
    password?: string;
    max: number;
    ssl: DatabaseSslConfiguration;
  };
}

function splitCertificatesPem(value: string): string[] {
  const matches = value.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/gu) ?? [];
  return matches.map((item) => item.trim());
}

function validateCertificateAuthorityMaterial(
  certificatePem: string,
  privateKeyPem: string,
): void {
  const certificate = new X509Certificate(certificatePem);
  if (!certificate.ca) {
    throw new Error('DEVICE_CERTIFICATE_CA_CERTIFICATE_FILE must contain a CA certificate');
  }
  if (Date.parse(certificate.validFrom) > Date.now()) {
    throw new Error('DEVICE_CERTIFICATE_CA_CERTIFICATE_FILE is not yet valid');
  }
  if (Date.parse(certificate.validTo) <= Date.now()) {
    throw new Error('DEVICE_CERTIFICATE_CA_CERTIFICATE_FILE is expired');
  }
  const privateKey = createPrivateKey(privateKeyPem);
  const derivedPublic = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  const suppliedPublic = certificate.publicKey.export({ type: 'spki', format: 'der' });
  if (!Buffer.from(derivedPublic).equals(Buffer.from(suppliedPublic))) {
    throw new Error('DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE does not match the CA certificate public key');
  }
}

function validateAttestationVerifierPublicKey(publicKeyPem: string): void {
  const publicKey = createPublicKey(publicKeyPem);
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('DEVICE_CERTIFICATE_ATTESTATION_PUBLIC_KEY_FILE must contain an Ed25519 public key');
  }
}

function parseInteger(value: string | undefined, fallback: number, name: string, min: number, max: number): number {
  const parsed = value === undefined || value === '' ? fallback : Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return parsed;
}

function parseBoolean(value: string | undefined, fallback: boolean, name: string): boolean {
  if (value === undefined || value === '') return fallback;
  if (value === 'true') return true;
  if (value === 'false') return false;
  throw new Error(`${name} must be true or false`);
}

function parseTrustProxy(value: string | undefined): AppConfig['trustProxy'] {
  if (!value || value === 'false') return false;
  if (value === 'true') throw new Error('TRUST_PROXY=true is unsafe; use a fixed hop count or explicit CIDRs');
  if (/^[1-5]$/u.test(value)) return Number(value);
  const cidrs = value.split(',').map((item) => item.trim()).filter(Boolean);
  if (cidrs.length === 0 || cidrs.some((item) => !/^[0-9a-fA-F.:/]+$/u.test(item))) {
    throw new Error('TRUST_PROXY must be false, a hop count from 1 to 5, or comma-separated IP/CIDR entries');
  }
  return cidrs;
}

function parseDemoSharedNatSourceIp(
  value: string | undefined,
  demoBootstrapEnabled: boolean,
  demoLanCidr: Ipv4Cidr | undefined,
  trustProxy: AppConfig['trustProxy'],
): string | undefined {
  if (value === undefined || value === '') return undefined;
  if (!demoBootstrapEnabled || !demoLanCidr) {
    throw new Error('DEMO_SHARED_NAT_SOURCE_IP requires DEMO_BOOTSTRAP_ENABLED=true');
  }
  if (isIP(value) !== 4 || value.split('.').map(Number).join('.') !== value) {
    throw new Error('DEMO_SHARED_NAT_SOURCE_IP must be one canonical IPv4 address');
  }
  const [first = -1, second = -1] = value.split('.').map(Number);
  const privateAddress = first === 10
    || (first === 172 && second >= 16 && second <= 31)
    || (first === 192 && second === 168);
  if (!privateAddress) {
    throw new Error('DEMO_SHARED_NAT_SOURCE_IP must be a private RFC1918 IPv4 address');
  }
  if (ipv4CidrsOverlap(parseIpv4Cidr(`${value}/32`), demoLanCidr)) {
    throw new Error('DEMO_SHARED_NAT_SOURCE_IP must be outside DEMO_LAN_CIDR');
  }
  if (!Array.isArray(trustProxy) || trustProxy.length !== 1) {
    throw new Error(
      'DEMO_SHARED_NAT_SOURCE_IP requires TRUST_PROXY to be one exact canonical IPv4 /32',
    );
  }
  const trustedProxy = trustProxy[0];
  let canonicalTrustedProxy: string;
  try {
    canonicalTrustedProxy = parseIpv4Cidr(trustedProxy ?? '').canonical;
  } catch {
    throw new Error(
      'DEMO_SHARED_NAT_SOURCE_IP requires TRUST_PROXY to be one exact canonical IPv4 /32',
    );
  }
  if (
    !trustedProxy
    || !trustedProxy.endsWith('/32')
    || canonicalTrustedProxy !== trustedProxy
    || trustedProxy === `${value}/32`
  ) {
    throw new Error(
      'DEMO_SHARED_NAT_SOURCE_IP requires TRUST_PROXY to be a distinct exact canonical IPv4 /32',
    );
  }
  return value;
}

function ipv6ToBigInt(value: string): bigint | null {
  if (isIP(value) !== 6 || value.includes('.')) return null;
  const parts = value.toLowerCase().split('::');
  if (parts.length > 2) return null;
  const parseHextets = (part: string): number[] => {
    if (part === '') return [];
    return part.split(':').map((item) => {
      if (!/^[0-9a-f]{1,4}$/u.test(item)) return -1;
      return Number.parseInt(item, 16);
    });
  };
  const left = parseHextets(parts[0] ?? '');
  const right = parseHextets(parts[1] ?? '');
  if (left.includes(-1) || right.includes(-1)) return null;
  const omitted = parts.length === 2 ? 8 - left.length - right.length : 0;
  if (omitted < 0 || (parts.length === 1 && left.length !== 8)) return null;
  const hextets = [
    ...left,
    ...Array.from({ length: omitted }, () => 0),
    ...right,
  ];
  if (hextets.length !== 8) return null;
  return hextets.reduce((result, hextet) => (result << 16n) | BigInt(hextet), 0n);
}

function ipv6HasHostBits(address: string, prefix: number): boolean {
  const numeric = ipv6ToBigInt(address);
  if (numeric === null) return true;
  if (prefix === 128) return false;
  const hostBits = 128n - BigInt(prefix);
  const hostMask = (1n << hostBits) - 1n;
  return (numeric & hostMask) !== 0n;
}

function parseIpCidrAllowlist(value: string | undefined, name: string): string[] {
  const entries = (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);
  if (entries.length === 0 || entries.length > 64 || new Set(entries).size !== entries.length) {
    throw new Error(`${name} must contain 1 to 64 unique comma-separated IP/CIDR entries`);
  }
  for (const entry of entries) {
    const separator = entry.lastIndexOf('/');
    const address = separator === -1 ? entry : entry.slice(0, separator);
    const prefixText = separator === -1 ? '' : entry.slice(separator + 1);
    const family = isIP(address);
    const maximumPrefix = family === 4 ? 32 : family === 6 ? 128 : 0;
    const prefix = prefixText === '' ? maximumPrefix : Number(prefixText);
    if (maximumPrefix === 0 || !Number.isInteger(prefix) || prefix < 0 || prefix > maximumPrefix) {
      throw new Error(`${name} contains an invalid IP/CIDR entry`);
    }
    if (separator !== -1) {
      if (family === 4 && parseIpv4Cidr(entry).canonical !== entry) {
        throw new Error(`${name} CIDR entries must be canonical network addresses without host bits`);
      }
      if (family === 6 && ipv6HasHostBits(address, prefix)) {
        throw new Error(`${name} CIDR entries must be canonical network addresses without host bits`);
      }
    }
  }
  return entries;
}

function parseTokenList(
  value: string | undefined,
  fallback: readonly string[],
  name: string,
  options: { minItems: number; maxItems: number; pattern: RegExp },
): string[] {
  const entries = (value === undefined || value === ''
    ? [...fallback]
    : value.split(',').map((item) => item.trim()).filter(Boolean));
  if (
    entries.length < options.minItems
    || entries.length > options.maxItems
    || new Set(entries).size !== entries.length
    || entries.some((entry) => !options.pattern.test(entry))
  ) {
    throw new Error(`${name} contains invalid or duplicate entries`);
  }
  return entries;
}

function parseProviderCommandJson(value: string | undefined, name: string): string {
  if (!value) throw new Error(`${name} is required`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error(`${name} must be a JSON string array`);
  }
  if (
    !Array.isArray(parsed)
    || parsed.length < 1
    || parsed.length > 16
    || parsed.some((item) => typeof item !== 'string' || item.length === 0 || item.length > 1024 || /[\0\r\n]/u.test(item))
  ) {
    throw new Error(`${name} must be a JSON string array with 1 to 16 safe arguments`);
  }
  if (parsed.some((item) => /\b(?:private|pfx|pkcs12|password|seed|token)\b/iu.test(item))) {
    throw new Error(`${name} must not pass secret-like material through command arguments`);
  }
  return value;
}

function parseOidcIssuer(value: string | undefined, name: string): string {
  if (!value) throw new Error(`${name} is required`);
  const issuer = new URL(value);
  if (
    issuer.protocol !== 'https:'
    || issuer.username
    || issuer.password
    || issuer.search
    || issuer.hash
  ) {
    throw new Error(`${name} must be an HTTPS issuer URL without credentials, query, or fragment`);
  }
  return issuer.href;
}

function parseOptionalExactHttpsOrigin(value: string | undefined, name: string): URL | undefined {
  if (value === undefined) return undefined;

  let origin: URL;
  try {
    origin = new URL(value);
  } catch {
    throw new Error(`${name} must be an exact HTTPS origin without credentials, path, query, or fragment`);
  }

  const exactOriginSyntax = /^https:\/\/([^/?#\\]+)\/?$/iu.exec(value);
  if (
    value !== value.trim()
    || /[\u0000-\u0020\u007f]/u.test(value)
    || !exactOriginSyntax?.[1]
    || exactOriginSyntax[1].includes('@')
    || origin.protocol !== 'https:'
    || origin.username
    || origin.password
    || origin.pathname !== '/'
    || origin.search
    || origin.hash
  ) {
    throw new Error(`${name} must be an exact HTTPS origin without credentials, path, query, or fragment`);
  }

  return origin;
}

function parseGatewayPools(value: string | undefined, gatewayIds: readonly string[]): Readonly<Record<string, Ipv4Cidr>> {
  const entries = (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);
  const pools: Record<string, Ipv4Cidr> = {};
  for (const entry of entries) {
    const separator = entry.indexOf('=');
    const gatewayId = separator > 0 ? entry.slice(0, separator).trim() : '';
    const cidrText = separator > 0 ? entry.slice(separator + 1).trim() : '';
    if (!gatewayIds.includes(gatewayId) || gatewayId in pools || cidrText.length === 0) {
      throw new Error('TUNNEL_GATEWAY_POOLS must contain one unique gateway-id=IPv4-CIDR entry for every gateway');
    }
    const cidr = parseIpv4Cidr(cidrText);
    // A /24 per gateway provides 254 addresses. With four gateway nodes it
    // leaves at least 762 addresses after a single-node loss, well above the
    // 300-session acceptance target. Larger pools down to /16 are supported.
    if (cidr.prefix < 16 || cidr.prefix > 24) {
      throw new Error('Each TUNNEL_GATEWAY_POOLS CIDR must have a prefix from /16 through /24');
    }
    pools[gatewayId] = cidr;
  }
  if (Object.keys(pools).length !== gatewayIds.length || gatewayIds.some((gatewayId) => !(gatewayId in pools))) {
    throw new Error('TUNNEL_GATEWAY_POOLS must contain one unique gateway-id=IPv4-CIDR entry for every gateway');
  }
  const poolEntries = Object.entries(pools);
  for (let left = 0; left < poolEntries.length; left += 1) {
    for (let right = left + 1; right < poolEntries.length; right += 1) {
      if (ipv4CidrsOverlap(poolEntries[left]![1], poolEntries[right]![1])) {
        throw new Error('TUNNEL_GATEWAY_POOLS CIDRs must not overlap');
      }
    }
  }
  return Object.freeze(pools);
}

function parseGatewayProtectedNetworks(
  value: string | undefined,
  gatewayIds: readonly string[],
): Readonly<Record<string, Ipv4Cidr>> {
  const entries = (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);
  const networks: Record<string, Ipv4Cidr> = {};
  for (const entry of entries) {
    const separator = entry.indexOf('=');
    const gatewayId = separator > 0 ? entry.slice(0, separator).trim() : '';
    const cidrText = separator > 0 ? entry.slice(separator + 1).trim() : '';
    if (!gatewayIds.includes(gatewayId) || gatewayId in networks || cidrText.length === 0) {
      throw new Error(
        'TUNNEL_GATEWAY_PROTECTED_NETWORKS must contain one unique gateway-id=IPv4-CIDR entry for every gateway',
      );
    }
    const cidr = parseIpv4Cidr(cidrText);
    if (cidr.canonical !== cidrText || cidr.prefix < 16 || cidr.prefix > 30) {
      throw new Error(
        'Each TUNNEL_GATEWAY_PROTECTED_NETWORKS entry must be a canonical IPv4 CIDR with a /16 through /30 prefix',
      );
    }
    networks[gatewayId] = cidr;
  }
  if (
    Object.keys(networks).length !== gatewayIds.length
    || gatewayIds.some((gatewayId) => !(gatewayId in networks))
  ) {
    throw new Error(
      'TUNNEL_GATEWAY_PROTECTED_NETWORKS must contain one unique gateway-id=IPv4-CIDR entry for every gateway',
    );
  }
  return Object.freeze(networks);
}

function parseGatewayProtectedDnsServers(
  value: string | undefined,
  gatewayIds: readonly string[],
  protectedNetworks: Readonly<Record<string, Ipv4Cidr>>,
): Readonly<Record<string, string>> {
  const entries = (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);
  const servers: Record<string, string> = {};
  for (const entry of entries) {
    const separator = entry.indexOf('=');
    const gatewayId = separator > 0 ? entry.slice(0, separator).trim() : '';
    const address = separator > 0 ? entry.slice(separator + 1).trim() : '';
    const network = protectedNetworks[gatewayId];
    const canonicalAddress = address.split('.').map((part) => String(Number(part))).join('.');
    if (
      !gatewayIds.includes(gatewayId)
      || gatewayId in servers
      || isIP(address) !== 4
      || canonicalAddress !== address
      || network === undefined
      || !isUsableIpv4HostInCidr(address, network)
    ) {
      throw new Error(
        'TUNNEL_GATEWAY_PROTECTED_DNS_SERVERS must contain one canonical, usable gateway-id=IPv4 entry inside each protected network',
      );
    }
    servers[gatewayId] = address;
  }
  if (
    Object.keys(servers).length !== gatewayIds.length
    || gatewayIds.some((gatewayId) => !(gatewayId in servers))
  ) {
    throw new Error(
      'TUNNEL_GATEWAY_PROTECTED_DNS_SERVERS must contain one canonical, usable gateway-id=IPv4 entry inside each protected network',
    );
  }
  return Object.freeze(servers);
}

function parseGatewayEndpoints(
  value: string | undefined,
  gatewayIds: readonly string[],
): readonly TunnelGatewayEndpoint[] {
  const entries = (value ?? '').split(',').map((item) => item.trim()).filter(Boolean);
  const endpoints: TunnelGatewayEndpoint[] = [];
  const seenGatewayIds = new Set<string>();
  const seenPhysicalEndpoints = new Set<string>();
  for (const entry of entries) {
    const separator = entry.indexOf('=');
    const gatewayId = separator > 0 ? entry.slice(0, separator).trim() : '';
    const endpointText = separator > 0 ? entry.slice(separator + 1).trim() : '';
    if (!gatewayIds.includes(gatewayId) || seenGatewayIds.has(gatewayId) || endpointText.length === 0) {
      throw new Error(
        'TUNNEL_GATEWAY_ENDPOINTS must contain one unique gateway-id=ikev2://address, '
        + 'gateway-id=udp://address:port, or gateway-id=tcp://address:port entry for every gateway',
      );
    }
    let endpoint: URL;
    try {
      endpoint = new URL(endpointText);
    } catch {
      throw new Error('TUNNEL_GATEWAY_ENDPOINTS contains an invalid endpoint URL');
    }
    const protocol = endpoint.protocol === 'ikev2:'
      ? 'ikev2'
      : endpoint.protocol === 'udp:'
        ? 'udp'
        : endpoint.protocol === 'tcp:'
          ? 'tcp'
          : null;
    const unbracketedHost = endpoint.hostname.startsWith('[') && endpoint.hostname.endsWith(']')
      ? endpoint.hostname.slice(1, -1)
      : endpoint.hostname;
    const port = endpoint.port === '' && protocol === 'ikev2'
      ? 500
      : Number(endpoint.port);
    if (
      protocol === null
      || endpoint.username
      || endpoint.password
      || endpoint.pathname !== ''
      || endpoint.search
      || endpoint.hash
      || endpoint.hostname.length === 0
      || isIP(unbracketedHost) === 0
      || !Number.isInteger(port)
      || port < 1
      || port > 65_535
      || (protocol === 'ikev2' && port !== 500)
    ) {
      throw new Error(
        'TUNNEL_GATEWAY_ENDPOINTS entries must be exact IP-literal ikev2://address, udp://address:port, or tcp://address:port endpoints',
      );
    }
    const physicalKey = `${protocol}|${unbracketedHost.toLowerCase()}|${port}`;
    if (seenPhysicalEndpoints.has(physicalKey)) {
      throw new Error('TUNNEL_GATEWAY_ENDPOINTS must not assign one physical endpoint to multiple gateway IDs');
    }
    seenGatewayIds.add(gatewayId);
    seenPhysicalEndpoints.add(physicalKey);
    endpoints.push(Object.freeze({
      gatewayId,
      protocol,
      host: unbracketedHost.toLowerCase(),
      port,
    }));
  }
  if (
    endpoints.length !== gatewayIds.length
    || gatewayIds.some((gatewayId) => !seenGatewayIds.has(gatewayId))
  ) {
    throw new Error(
      'TUNNEL_GATEWAY_ENDPOINTS must contain one unique gateway-id=ikev2://address, '
      + 'gateway-id=udp://address:port, or gateway-id=tcp://address:port entry for every gateway',
    );
  }
  return Object.freeze(endpoints);
}

function secret(
  env: NodeJS.ProcessEnv,
  name: string,
  production: boolean,
  options: { required: boolean; minLength?: number },
): string | null {
  const filePath = env[`${name}_FILE`];
  let value: string | undefined;
  if (filePath) {
    value = readFileSync(filePath, 'utf8').replace(/[\r\n]+$/u, '');
  } else if (env[name]) {
    if (production) {
      throw new Error(`${name} must be provided through ${name}_FILE in production`);
    }
    value = env[name];
  }
  if (!value) {
    if (options.required) throw new Error(`${name}_FILE is required`);
    return null;
  }
  if (options.minLength !== undefined && Buffer.byteLength(value, 'utf8') < options.minLength) {
    throw new Error(`${name} must contain at least ${options.minLength} bytes`);
  }
  return value;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const nodeEnv = env.NODE_ENV ?? 'development';
  if (!['development', 'test', 'production'].includes(nodeEnv)) {
    throw new Error('NODE_ENV must be development, test, or production');
  }
  const production = nodeEnv === 'production';
  const demoBootstrapEnabled = parseBoolean(env.DEMO_BOOTSTRAP_ENABLED, false, 'DEMO_BOOTSTRAP_ENABLED');
  if (production && demoBootstrapEnabled) {
    throw new Error('DEMO_BOOTSTRAP_ENABLED is forbidden in production');
  }
  const demoLanCidr = demoBootstrapEnabled
    ? parseIpv4Cidr(env.DEMO_LAN_CIDR ?? '192.168.0.0/24')
    : undefined;
  if (demoLanCidr && (demoLanCidr.prefix < 8 || demoLanCidr.prefix > 30)) {
    throw new Error('DEMO_LAN_CIDR must identify a bounded IPv4 LAN with prefix /8 through /30');
  }
  const demoClientDownloadRoot = demoBootstrapEnabled
    ? resolve(env.DEMO_CLIENT_DOWNLOAD_ROOT ?? './client/windows/artifacts/release')
    : undefined;
  const trustProxy = parseTrustProxy(env.TRUST_PROXY);
  const demoSharedNatSourceIp = parseDemoSharedNatSourceIp(
    env.DEMO_SHARED_NAT_SOURCE_IP,
    demoBootstrapEnabled,
    demoLanCidr,
    trustProxy,
  );
  const requireHexShieldRuntime = parseBoolean(
    env.APPLICATION_RUNTIME_REQUIRE_HEXSHIELD,
    false,
    'APPLICATION_RUNTIME_REQUIRE_HEXSHIELD',
  );
  const requireHexDnsRuntime = parseBoolean(
    env.APPLICATION_RUNTIME_REQUIRE_HEXDNS,
    false,
    'APPLICATION_RUNTIME_REQUIRE_HEXDNS',
  );
  if (requireHexDnsRuntime && !requireHexShieldRuntime) {
    throw new Error('APPLICATION_RUNTIME_REQUIRE_HEXDNS=true requires APPLICATION_RUNTIME_REQUIRE_HEXSHIELD=true');
  }
  if (production && (!requireHexShieldRuntime || !requireHexDnsRuntime)) {
    throw new Error(
      'Production requires APPLICATION_RUNTIME_REQUIRE_HEXSHIELD=true and APPLICATION_RUNTIME_REQUIRE_HEXDNS=true',
    );
  }
  const externalApplicationRuntime = requireHexShieldRuntime
    ? {
      requireHexShield: true,
      requireHexDns: requireHexDnsRuntime,
      maximumSnapshotAgeSeconds: parseInteger(
        env.APPLICATION_RUNTIME_MAX_SNAPSHOT_AGE_SECONDS,
        120,
        'APPLICATION_RUNTIME_MAX_SNAPSHOT_AGE_SECONDS',
        30,
        3600,
      ),
    }
    : undefined;
  const sessionSecret = secret(env, 'SESSION_SECRET', production, { required: true, minLength: 32 });
  const fieldEncryptionKey = secret(env, 'FIELD_ENCRYPTION_KEY', production, { required: true, minLength: 32 });

  const privateKeyPath = env.POLICY_SIGNING_PRIVATE_KEY_FILE;
  const publicKeyPath = env.POLICY_SIGNING_PUBLIC_KEY_FILE;
  const signingKeyId = env.POLICY_SIGNING_KEY_ID;
  let policySigning: AppConfig['policySigning'] = null;
  if (privateKeyPath || publicKeyPath || signingKeyId) {
    if (!privateKeyPath || !publicKeyPath || !signingKeyId) {
      throw new Error('POLICY_SIGNING_PRIVATE_KEY_FILE, POLICY_SIGNING_PUBLIC_KEY_FILE, and POLICY_SIGNING_KEY_ID must be set together');
    }
    const privateKeyPem = readFileSync(privateKeyPath, 'utf8');
    const publicKeyPem = readFileSync(publicKeyPath, 'utf8');
    const privateKey = createPrivateKey(privateKeyPem);
    const publicKey = createPublicKey(publicKeyPem);
    if (privateKey.asymmetricKeyType !== 'ed25519' || publicKey.asymmetricKeyType !== 'ed25519') {
      throw new Error('Policy signing keys must be Ed25519 keys');
    }
    const derivedPublic = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
    const suppliedPublic = publicKey.export({ type: 'spki', format: 'der' });
    if (!Buffer.from(derivedPublic).equals(Buffer.from(suppliedPublic))) {
      throw new Error('Policy signing public key does not match the private key');
    }
    policySigning = { privateKeyPem, publicKeyPem, keyId: signingKeyId };
  } else if (production) {
    throw new Error('Policy signing keys are required in production');
  }

  const releaseArtifactSigningFormat = env.RELEASE_ARTIFACT_SIGNING_FORMAT ?? (production ? 'v2' : 'legacy');
  if (releaseArtifactSigningFormat !== 'legacy' && releaseArtifactSigningFormat !== 'v2') {
    throw new Error('RELEASE_ARTIFACT_SIGNING_FORMAT must be legacy or v2');
  }
  if (production && releaseArtifactSigningFormat !== 'v2') {
    throw new Error('Production requires RELEASE_ARTIFACT_SIGNING_FORMAT=v2');
  }
  const releaseArtifactSigning: AppConfig['releaseArtifactSigning'] = releaseArtifactSigningFormat === 'legacy'
    ? { format: 'legacy' }
    : {
      format: 'v2',
      mlDsa65KeyId: parseTokenList(
        env.RELEASE_ARTIFACT_ML_DSA65_KEY_ID,
        [],
        'RELEASE_ARTIFACT_ML_DSA65_KEY_ID',
        { minItems: 1, maxItems: 1, pattern: /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u },
      )[0]!,
      mlDsa65ProviderCommand: parseProviderCommandJson(
        env.RELEASE_ARTIFACT_ML_DSA65_PROVIDER_COMMAND_JSON,
        'RELEASE_ARTIFACT_ML_DSA65_PROVIDER_COMMAND_JSON',
      ),
    };

  const oidcSessionBridgeEnabled = parseBoolean(
    env.OIDC_SESSION_BRIDGE_ENABLED,
    false,
    'OIDC_SESSION_BRIDGE_ENABLED',
  );
  let oidcSessionBridge: AppConfig['oidcSessionBridge'] = null;
  if (oidcSessionBridgeEnabled) {
    const jwksPath = env.OIDC_SESSION_JWKS_FILE;
    if (!jwksPath) throw new Error('OIDC_SESSION_JWKS_FILE is required when OIDC_SESSION_BRIDGE_ENABLED=true');
    let jwks: unknown;
    try {
      jwks = JSON.parse(readFileSync(jwksPath, 'utf8'));
    } catch {
      throw new Error('OIDC_SESSION_JWKS_FILE must contain a valid JSON Web Key Set');
    }
    if (
      !jwks
      || typeof jwks !== 'object'
      || !Array.isArray((jwks as { keys?: unknown }).keys)
      || (jwks as { keys: unknown[] }).keys.length < 1
      || (jwks as { keys: unknown[] }).keys.length > 50
    ) {
      throw new Error('OIDC_SESSION_JWKS_FILE must contain 1 to 50 JWK keys');
    }
    const idTokenAudience = env.OIDC_SESSION_ID_TOKEN_AUDIENCE;
    const accessTokenAudience = env.OIDC_SESSION_ACCESS_TOKEN_AUDIENCE;
    if (!idTokenAudience || !accessTokenAudience) {
      throw new Error(
        'OIDC_SESSION_ID_TOKEN_AUDIENCE and OIDC_SESSION_ACCESS_TOKEN_AUDIENCE are required when OIDC_SESSION_BRIDGE_ENABLED=true',
      );
    }
    const audiencePattern = /^[A-Za-z0-9][A-Za-z0-9._:/-]{2,255}$/u;
    if (!audiencePattern.test(idTokenAudience) || !audiencePattern.test(accessTokenAudience)) {
      throw new Error('OIDC session audiences contain invalid characters');
    }
    const adminDeviceBindingRequired = parseBoolean(
      env.OIDC_SESSION_REQUIRE_ADMIN_DEVICE,
      false,
      'OIDC_SESSION_REQUIRE_ADMIN_DEVICE',
    );
    const adminDeviceClaimName = env.OIDC_SESSION_ADMIN_DEVICE_CLAIM ?? 'st_admin_device_id';
    if (!/^[A-Za-z_][A-Za-z0-9_.:-]{1,80}$/u.test(adminDeviceClaimName)) {
      throw new Error('OIDC_SESSION_ADMIN_DEVICE_CLAIM is invalid');
    }
    const securityEpochClaim = env.OIDC_SESSION_SECURITY_EPOCH_CLAIM ?? 'auth_epoch';
    if (!/^[A-Za-z_][A-Za-z0-9_.:-]{1,80}$/u.test(securityEpochClaim)) {
      throw new Error('OIDC_SESSION_SECURITY_EPOCH_CLAIM is invalid');
    }
    const allowedAdminDeviceIds = parseTokenList(
      env.OIDC_SESSION_ADMIN_DEVICE_IDS,
      [],
      'OIDC_SESSION_ADMIN_DEVICE_IDS',
      { minItems: adminDeviceBindingRequired ? 1 : 0, maxItems: 500, pattern: /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u },
    );
    oidcSessionBridge = {
      issuer: parseOidcIssuer(env.OIDC_SESSION_ISSUER, 'OIDC_SESSION_ISSUER'),
      idTokenAudience,
      accessTokenAudience,
      jwks,
      mfaMethods: parseTokenList(
        env.OIDC_SESSION_MFA_METHODS,
        ['otp', 'totp', 'mfa', 'webauthn', 'smartcard'],
        'OIDC_SESSION_MFA_METHODS',
        { minItems: 1, maxItems: 20, pattern: /^[A-Za-z0-9._:-]{2,50}$/u },
      ),
      securityEpochClaim,
      maxMfaAgeSeconds: parseInteger(
        env.OIDC_SESSION_MAX_MFA_AGE_SECONDS,
        28_800,
        'OIDC_SESSION_MAX_MFA_AGE_SECONDS',
        60,
        28_800,
      ),
      clockToleranceSeconds: parseInteger(
        env.OIDC_SESSION_CLOCK_TOLERANCE_SECONDS,
        60,
        'OIDC_SESSION_CLOCK_TOLERANCE_SECONDS',
        0,
        300,
      ),
      adminDeviceBinding: {
        requiredForAdminSessions: adminDeviceBindingRequired,
        claimName: adminDeviceClaimName,
        allowedDeviceIds: allowedAdminDeviceIds,
      },
    };
  }

  const tunnelBrokerEnabled = parseBoolean(env.TUNNEL_BROKER_ENABLED, false, 'TUNNEL_BROKER_ENABLED');
  const tunnelPrivateKeyPath = env.TUNNEL_ASSERTION_PRIVATE_KEY_FILE;
  const tunnelPublicKeyPath = env.TUNNEL_ASSERTION_PUBLIC_KEY_FILE;
  const tunnelSigningKeyId = env.TUNNEL_ASSERTION_SIGNING_KEY_ID;
  let tunnelBroker: AppConfig['tunnelBroker'] = null;
  if (tunnelBrokerEnabled) {
    if (!tunnelPrivateKeyPath || !tunnelPublicKeyPath || !tunnelSigningKeyId) {
      throw new Error(
        'TUNNEL_ASSERTION_PRIVATE_KEY_FILE, TUNNEL_ASSERTION_PUBLIC_KEY_FILE, and '
        + 'TUNNEL_ASSERTION_SIGNING_KEY_ID are required when TUNNEL_BROKER_ENABLED=true',
      );
    }
    const privateKeyPem = readFileSync(tunnelPrivateKeyPath, 'utf8');
    const publicKeyPem = readFileSync(tunnelPublicKeyPath, 'utf8');
    const privateKey = createPrivateKey(privateKeyPem);
    const publicKey = createPublicKey(publicKeyPem);
    if (privateKey.asymmetricKeyType !== 'ed25519' || publicKey.asymmetricKeyType !== 'ed25519') {
      throw new Error('Tunnel assertion signing keys must be Ed25519 keys');
    }
    const derivedPublic = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
    const suppliedPublic = publicKey.export({ type: 'spki', format: 'der' });
    if (!Buffer.from(derivedPublic).equals(Buffer.from(suppliedPublic))) {
      throw new Error('Tunnel assertion signing public key does not match the private key');
    }
    if (policySigning) {
      const policyPublic = createPublicKey(policySigning.publicKeyPem).export({ type: 'spki', format: 'der' });
      if (Buffer.from(policyPublic).equals(Buffer.from(suppliedPublic))) {
        throw new Error('Tunnel assertion signing key must be independent from the policy signing key');
      }
    }
    const tunnelAssertionSigningFormat = env.TUNNEL_ASSERTION_SIGNING_FORMAT ?? (production ? 'v2' : 'legacy');
    if (tunnelAssertionSigningFormat !== 'legacy' && tunnelAssertionSigningFormat !== 'v2') {
      throw new Error('TUNNEL_ASSERTION_SIGNING_FORMAT must be legacy or v2');
    }
    if (production && tunnelAssertionSigningFormat !== 'v2') {
      throw new Error('Production requires TUNNEL_ASSERTION_SIGNING_FORMAT=v2');
    }
    const tunnelAssertionAcceptanceMode = env.TUNNEL_ASSERTION_ACCEPTANCE_MODE ?? (production ? 'ga' : 'migration');
    if (tunnelAssertionAcceptanceMode !== 'migration' && tunnelAssertionAcceptanceMode !== 'ga') {
      throw new Error('TUNNEL_ASSERTION_ACCEPTANCE_MODE must be migration or ga');
    }
    if (production && tunnelAssertionAcceptanceMode !== 'ga') {
      throw new Error('Production requires TUNNEL_ASSERTION_ACCEPTANCE_MODE=ga');
    }
    if (tunnelAssertionSigningFormat === 'legacy' && tunnelAssertionAcceptanceMode === 'ga') {
      throw new Error('TUNNEL_ASSERTION_ACCEPTANCE_MODE=ga requires TUNNEL_ASSERTION_SIGNING_FORMAT=v2');
    }
    let tunnelAssertionSigning: NonNullable<AppConfig['tunnelBroker']>['tunnelAssertionSigning'];
    if (tunnelAssertionSigningFormat === 'legacy') {
      tunnelAssertionSigning = { format: 'legacy', acceptanceMode: 'migration' };
    } else {
      const tunnelAssertionMlDsa65KeyId = parseTokenList(
        env.TUNNEL_ASSERTION_ML_DSA65_KEY_ID,
        [],
        'TUNNEL_ASSERTION_ML_DSA65_KEY_ID',
        { minItems: 1, maxItems: 1, pattern: /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u },
      )[0]!;
      const acceptedMlDsa65KeyIds = parseTokenList(
        env.TUNNEL_ASSERTION_ACCEPTED_ML_DSA65_KEY_IDS,
        [tunnelAssertionMlDsa65KeyId],
        'TUNNEL_ASSERTION_ACCEPTED_ML_DSA65_KEY_IDS',
        { minItems: 1, maxItems: 16, pattern: /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u },
      );
      if (!acceptedMlDsa65KeyIds.includes(tunnelAssertionMlDsa65KeyId)) {
        throw new Error('TUNNEL_ASSERTION_ACCEPTED_ML_DSA65_KEY_IDS must include TUNNEL_ASSERTION_ML_DSA65_KEY_ID');
      }
      tunnelAssertionSigning = {
        format: 'v2',
        acceptanceMode: tunnelAssertionAcceptanceMode,
        mlDsa65KeyId: tunnelAssertionMlDsa65KeyId,
        acceptedMlDsa65KeyIds,
        mlDsa65ProviderCommand: parseProviderCommandJson(
          env.TUNNEL_ASSERTION_ML_DSA65_PROVIDER_COMMAND_JSON,
          'TUNNEL_ASSERTION_ML_DSA65_PROVIDER_COMMAND_JSON',
        ),
      };
    }
    const firewallPrivateKeyPath = env.FIREWALL_POLICY_SIGNING_PRIVATE_KEY_FILE;
    const firewallPublicKeyPath = env.FIREWALL_POLICY_SIGNING_PUBLIC_KEY_FILE;
    const firewallSigningKeyId = env.FIREWALL_POLICY_SIGNING_KEY_ID;
    if (!firewallPrivateKeyPath || !firewallPublicKeyPath || !firewallSigningKeyId) {
      throw new Error(
        'FIREWALL_POLICY_SIGNING_PRIVATE_KEY_FILE, FIREWALL_POLICY_SIGNING_PUBLIC_KEY_FILE, and '
        + 'FIREWALL_POLICY_SIGNING_KEY_ID are required when TUNNEL_BROKER_ENABLED=true',
      );
    }
    const firewallPrivateKeyPem = readFileSync(firewallPrivateKeyPath, 'utf8');
    const firewallPublicKeyPem = readFileSync(firewallPublicKeyPath, 'utf8');
    const firewallPrivateKey = createPrivateKey(firewallPrivateKeyPem);
    const firewallPublicKey = createPublicKey(firewallPublicKeyPem);
    if (firewallPrivateKey.asymmetricKeyType !== 'ed25519' || firewallPublicKey.asymmetricKeyType !== 'ed25519') {
      throw new Error('Firewall policy signing keys must be Ed25519 keys');
    }
    const derivedFirewallPublic = createPublicKey(firewallPrivateKey).export({ type: 'spki', format: 'der' });
    const suppliedFirewallPublic = firewallPublicKey.export({ type: 'spki', format: 'der' });
    if (!Buffer.from(derivedFirewallPublic).equals(Buffer.from(suppliedFirewallPublic))) {
      throw new Error('Firewall policy signing public key does not match the private key');
    }
    if (Buffer.from(suppliedFirewallPublic).equals(Buffer.from(suppliedPublic))) {
      throw new Error('Firewall policy signing key must be independent from the tunnel assertion key');
    }
    if (policySigning) {
      const policyPublic = createPublicKey(policySigning.publicKeyPem).export({ type: 'spki', format: 'der' });
      if (Buffer.from(policyPublic).equals(Buffer.from(suppliedFirewallPublic))) {
        throw new Error('Firewall policy signing key must be independent from the application policy key');
      }
    }
    const gatewayIds = (env.TUNNEL_GATEWAY_IDS ?? '')
      .split(',')
      .map((value) => value.trim())
      .filter(Boolean);
    if (
      gatewayIds.length === 0
      || gatewayIds.length > 64
      || gatewayIds.some((value) => !/^[A-Za-z0-9][A-Za-z0-9._:-]{2,99}$/u.test(value))
      || new Set(gatewayIds).size !== gatewayIds.length
    ) {
      throw new Error('TUNNEL_GATEWAY_IDS must contain 1 to 64 unique, valid comma-separated gateway IDs');
    }
    const gatewayPools = parseGatewayPools(env.TUNNEL_GATEWAY_POOLS, gatewayIds);
    const gatewayProtectedNetworks = parseGatewayProtectedNetworks(
      env.TUNNEL_GATEWAY_PROTECTED_NETWORKS,
      gatewayIds,
    );
    const gatewayProtectedDnsServers = parseGatewayProtectedDnsServers(
      env.TUNNEL_GATEWAY_PROTECTED_DNS_SERVERS,
      gatewayIds,
      gatewayProtectedNetworks,
    );
    for (const protectedNetwork of Object.values(gatewayProtectedNetworks)) {
      if (Object.values(gatewayPools).some((pool) => (
        ipv4CidrsOverlap(protectedNetwork, pool)
      ))) {
        throw new Error(
          'TUNNEL_GATEWAY_PROTECTED_NETWORKS must not overlap any client tunnel pool',
        );
      }
    }
    const gatewayEndpoints = parseGatewayEndpoints(env.TUNNEL_GATEWAY_ENDPOINTS, gatewayIds);
    const gatewayMaximumSessions = parseInteger(
      env.TUNNEL_GATEWAY_MAXIMUM_SESSIONS,
      100,
      'TUNNEL_GATEWAY_MAXIMUM_SESSIONS',
      1,
      1_000_000,
    );
    for (const [gatewayId, pool] of Object.entries(gatewayPools)) {
      // Exclude the network address, broadcast address, and at least one
      // gateway-side tunnel address. The gateway agent performs the stricter
      // check that also accounts for every commissioned reserved address.
      const maximumClientAddresses = pool.broadcast - pool.network - 2;
      if (gatewayMaximumSessions > maximumClientAddresses) {
        throw new Error(
          `TUNNEL_GATEWAY_MAXIMUM_SESSIONS exceeds the allocatable client addresses in ${gatewayId}'s pool`,
        );
      }
    }
    if (!env.TUNNEL_BROKER_PUBLIC_ORIGIN) {
      throw new Error('TUNNEL_BROKER_PUBLIC_ORIGIN is required when TUNNEL_BROKER_ENABLED=true');
    }
    const brokerPublicOrigin = new URL(env.TUNNEL_BROKER_PUBLIC_ORIGIN);
    if (
      brokerPublicOrigin.protocol !== 'https:'
      || brokerPublicOrigin.username
      || brokerPublicOrigin.password
      || brokerPublicOrigin.pathname !== '/'
      || brokerPublicOrigin.search
      || brokerPublicOrigin.hash
    ) {
      throw new Error('TUNNEL_BROKER_PUBLIC_ORIGIN must be an exact HTTPS origin');
    }
    const sourceZone = env.TUNNEL_SOURCE_ZONE ?? 'managed_clients';
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/u.test(sourceZone)) {
      throw new Error('TUNNEL_SOURCE_ZONE is invalid');
    }
    const trustMtlsProxyHeaders = parseBoolean(
      env.TUNNEL_TRUST_MTLS_PROXY_HEADERS,
      false,
      'TUNNEL_TRUST_MTLS_PROXY_HEADERS',
    );
    if (trustMtlsProxyHeaders && trustProxy === false) {
      throw new Error('TUNNEL_TRUST_MTLS_PROXY_HEADERS requires a fixed TRUST_PROXY boundary');
    }
    const mtlsProxyCidrs = trustMtlsProxyHeaders
      ? parseIpCidrAllowlist(env.TUNNEL_MTLS_PROXY_CIDRS, 'TUNNEL_MTLS_PROXY_CIDRS')
      : [];
    tunnelBroker = {
      signing: { privateKeyPem, publicKeyPem, keyId: tunnelSigningKeyId },
      tunnelAssertionSigning,
      firewallSigning: {
        privateKeyPem: firewallPrivateKeyPem,
        publicKeyPem: firewallPublicKeyPem,
        keyId: firewallSigningKeyId,
      },
      gatewayIds,
      gatewayPools,
      gatewayProtectedNetworks,
      gatewayProtectedDnsServers,
      gatewayEndpoints,
      gatewayRuntimeHeartbeatTtlSeconds: parseInteger(
        env.TUNNEL_GATEWAY_RUNTIME_HEARTBEAT_TTL_SECONDS,
        15,
        'TUNNEL_GATEWAY_RUNTIME_HEARTBEAT_TTL_SECONDS',
        5,
        120,
      ),
      gatewayMaximumSessions,
      sourceZone,
      publicOrigin: brokerPublicOrigin,
      trustMtlsProxyHeaders,
      mtlsProxyCidrs,
      sessionTtlSeconds: parseInteger(
        env.TUNNEL_SESSION_TTL_SECONDS,
        28_800,
        'TUNNEL_SESSION_TTL_SECONDS',
        300,
        28_800,
      ),
      heartbeatLeaseSeconds: parseInteger(
        env.TUNNEL_HEARTBEAT_LEASE_SECONDS,
        180,
        'TUNNEL_HEARTBEAT_LEASE_SECONDS',
        60,
        600,
      ),
      firewallSnapshotTtlSeconds: parseInteger(
        env.FIREWALL_POLICY_SNAPSHOT_TTL_SECONDS,
        300,
        'FIREWALL_POLICY_SNAPSHOT_TTL_SECONDS',
        30,
        300,
      ),
      devicePostureMaxAgeSeconds: parseInteger(
        env.DEVICE_POSTURE_MAX_AGE_SECONDS,
        900,
        'DEVICE_POSTURE_MAX_AGE_SECONDS',
        360,
        3_600,
      ),
    };
  }

  const deviceCertificateAuthorityEnabled = parseBoolean(
    env.DEVICE_CERTIFICATE_CA_ENABLED,
    false,
    'DEVICE_CERTIFICATE_CA_ENABLED',
  );
  let deviceCertificateAuthority: AppConfig['deviceCertificateAuthority'] = null;
  let deviceCertificateBootstrapAuthorization:
    AppConfig['deviceCertificateBootstrapAuthorization'] = null;
  if (deviceCertificateAuthorityEnabled) {
    const certificatePath = env.DEVICE_CERTIFICATE_CA_CERTIFICATE_FILE;
    const privateKeyPath = env.DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE;
    const keyId = env.DEVICE_CERTIFICATE_CA_KEY_ID;
    if (!certificatePath || !privateKeyPath || !keyId) {
      throw new Error(
        'DEVICE_CERTIFICATE_CA_CERTIFICATE_FILE, DEVICE_CERTIFICATE_CA_PRIVATE_KEY_FILE, '
        + 'and DEVICE_CERTIFICATE_CA_KEY_ID are required when DEVICE_CERTIFICATE_CA_ENABLED=true',
      );
    }
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,100}$/u.test(keyId)) {
      throw new Error('DEVICE_CERTIFICATE_CA_KEY_ID is invalid');
    }
    const certificatePem = readFileSync(certificatePath, 'utf8');
    const privateKeyPem = readFileSync(privateKeyPath, 'utf8');
    validateCertificateAuthorityMaterial(certificatePem, privateKeyPem);
    const issuerCertificatesPem = env.DEVICE_CERTIFICATE_CA_ISSUER_CHAIN_FILE
      ? splitCertificatesPem(readFileSync(env.DEVICE_CERTIFICATE_CA_ISSUER_CHAIN_FILE, 'utf8'))
      : [];
    if (issuerCertificatesPem.length > 8) {
      throw new Error('DEVICE_CERTIFICATE_CA_ISSUER_CHAIN_FILE may contain at most 8 issuer certificates');
    }
    for (const issuer of issuerCertificatesPem) {
      // Parse now so a malformed issuer chain cannot be discovered only after
      // the API starts accepting lifecycle requests.
      new X509Certificate(issuer);
    }
    const allowUnattestedDemoIssuance = parseBoolean(
      env.DEVICE_CERTIFICATE_CA_ALLOW_UNATTESTED_DEMO_ISSUANCE,
      false,
      'DEVICE_CERTIFICATE_CA_ALLOW_UNATTESTED_DEMO_ISSUANCE',
    );
    if (production && allowUnattestedDemoIssuance) {
      throw new Error('DEVICE_CERTIFICATE_CA_ALLOW_UNATTESTED_DEMO_ISSUANCE is forbidden in production');
    }
    deviceCertificateBootstrapAuthorization = {
      hmacSecret: secret(
        env,
        'DEVICE_CERTIFICATE_BOOTSTRAP_HMAC_SECRET',
        production,
        { required: true, minLength: 32 },
      )!,
      maximumLifetimeSeconds: parseInteger(
        env.DEVICE_CERTIFICATE_BOOTSTRAP_MAX_LIFETIME_SECONDS,
        3600,
        'DEVICE_CERTIFICATE_BOOTSTRAP_MAX_LIFETIME_SECONDS',
        60,
        86_400,
      ),
    };
    const attestationVerifierName = env.DEVICE_CERTIFICATE_ATTESTATION_VERIFIER ?? 'disabled';
    let attestationVerifier: NonNullable<AppConfig['deviceCertificateAuthority']>['attestationVerifier'] = null;
    if (attestationVerifierName === 'ra-signed-verdict-v1') {
      const publicKeyPath = env.DEVICE_CERTIFICATE_ATTESTATION_PUBLIC_KEY_FILE;
      const attestationKeyId = env.DEVICE_CERTIFICATE_ATTESTATION_KEY_ID;
      if (!publicKeyPath || !attestationKeyId) {
        throw new Error(
          'DEVICE_CERTIFICATE_ATTESTATION_PUBLIC_KEY_FILE and DEVICE_CERTIFICATE_ATTESTATION_KEY_ID '
          + 'are required when DEVICE_CERTIFICATE_ATTESTATION_VERIFIER=ra-signed-verdict-v1',
        );
      }
      if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{1,99}$/u.test(attestationKeyId)) {
        throw new Error('DEVICE_CERTIFICATE_ATTESTATION_KEY_ID is invalid');
      }
      const publicKeyPem = readFileSync(publicKeyPath, 'utf8');
      validateAttestationVerifierPublicKey(publicKeyPem);
      attestationVerifier = {
        verifier: 'ra-signed-verdict-v1',
        publicKeyPem,
        keyId: attestationKeyId,
        maxStatementAgeSeconds: parseInteger(
          env.DEVICE_CERTIFICATE_ATTESTATION_MAX_STATEMENT_AGE_SECONDS,
          600,
          'DEVICE_CERTIFICATE_ATTESTATION_MAX_STATEMENT_AGE_SECONDS',
          60,
          86_400,
        ),
        maxClockSkewSeconds: parseInteger(
          env.DEVICE_CERTIFICATE_ATTESTATION_MAX_CLOCK_SKEW_SECONDS,
          60,
          'DEVICE_CERTIFICATE_ATTESTATION_MAX_CLOCK_SKEW_SECONDS',
          0,
          300,
        ),
      };
    } else if (attestationVerifierName !== 'disabled') {
      throw new Error('DEVICE_CERTIFICATE_ATTESTATION_VERIFIER must be disabled or ra-signed-verdict-v1');
    }
    deviceCertificateAuthority = {
      certificatePem,
      privateKeyPem,
      keyId,
      issuerCertificatesPem,
      leafValidityDays: parseInteger(
        env.DEVICE_CERTIFICATE_CA_LEAF_VALIDITY_DAYS,
        90,
        'DEVICE_CERTIFICATE_CA_LEAF_VALIDITY_DAYS',
        1,
        397,
      ),
      crlValidityHours: parseInteger(
        env.DEVICE_CERTIFICATE_CA_CRL_VALIDITY_HOURS,
        24,
        'DEVICE_CERTIFICATE_CA_CRL_VALIDITY_HOURS',
        1,
        168,
      ),
      allowUnattestedDemoIssuance,
      attestationVerifier,
    };
  }

  const publicBaseUrl = new URL(env.PUBLIC_BASE_URL ?? 'http://localhost:3000');
  if (!['http:', 'https:'].includes(publicBaseUrl.protocol) || publicBaseUrl.username || publicBaseUrl.password || publicBaseUrl.pathname !== '/') {
    throw new Error('PUBLIC_BASE_URL must be an http(s) origin without credentials or a path');
  }
  if (production && publicBaseUrl.protocol !== 'https:') throw new Error('PUBLIC_BASE_URL must use https in production');
  const adminPortalBaseUrl = parseOptionalExactHttpsOrigin(
    env.ADMIN_PORTAL_BASE_URL,
    'ADMIN_PORTAL_BASE_URL',
  );
  let demoOidcProvider: AppConfig['demoOidcProvider'];
  if (demoBootstrapEnabled && policySigning) {
    const redirectUris = (env.DEMO_OIDC_REDIRECT_URIS ?? 'http://127.0.0.1:48731/callback')
      .split(',')
      .map((value) => value.trim())
      .filter(Boolean);
    if (redirectUris.length < 1 || redirectUris.length > 10 || new Set(redirectUris).size !== redirectUris.length) {
      throw new Error('DEMO_OIDC_REDIRECT_URIS must contain one through ten unique exact URIs');
    }
    for (const value of redirectUris) {
      const redirect = new URL(value);
      const loopbackHttp = redirect.protocol === 'http:' && redirect.hostname === '127.0.0.1';
      if (
        (!loopbackHttp && redirect.protocol !== 'https:')
        || redirect.username
        || redirect.password
        || redirect.hash
      ) {
        throw new Error('DEMO_OIDC_REDIRECT_URIS accepts only HTTPS or exact IPv4 loopback HTTP redirect URIs');
      }
    }
    demoOidcProvider = {
      issuer: `${publicBaseUrl.origin}/api/v1/oidc`,
      clientId: 'secure-transmission-windows',
      accessTokenAudience: 'secure-transmission-tunnel-broker',
      redirectUris,
      signing: policySigning,
    };
  }
  if (tunnelBroker && tunnelBroker.publicOrigin.origin === publicBaseUrl.origin) {
    throw new Error('TUNNEL_BROKER_PUBLIC_ORIGIN must be distinct from PUBLIC_BASE_URL');
  }
  if (adminPortalBaseUrl?.origin === publicBaseUrl.origin) {
    throw new Error('ADMIN_PORTAL_BASE_URL must be distinct from PUBLIC_BASE_URL');
  }
  if (adminPortalBaseUrl && tunnelBroker?.publicOrigin.origin === adminPortalBaseUrl.origin) {
    throw new Error('ADMIN_PORTAL_BASE_URL must be distinct from TUNNEL_BROKER_PUBLIC_ORIGIN');
  }
  const cookieSecure = parseBoolean(env.COOKIE_SECURE, production, 'COOKIE_SECURE');
  if (production && !cookieSecure) throw new Error('COOKIE_SECURE cannot be disabled in production');

  const ssl = loadDatabaseSslConfiguration(env);

  const connectionString = env.DATABASE_URL;
  if (connectionString && production) {
    throw new Error('DATABASE_URL may expose credentials; use DATABASE_* and DATABASE_PASSWORD_FILE in production');
  }

  const database: AppConfig['database'] = {
    max: parseInteger(env.DATABASE_POOL_MAX, 20, 'DATABASE_POOL_MAX', 1, 100),
    ssl,
  };
  if (connectionString) {
    database.connectionString = connectionString;
  } else {
    database.host = env.DATABASE_HOST ?? '127.0.0.1';
    database.port = parseInteger(env.DATABASE_PORT, 5432, 'DATABASE_PORT', 1, 65535);
    database.database = env.DATABASE_NAME ?? 'secure_transmission';
    database.user = env.DATABASE_USER ?? 'secure_transmission';
    database.password = secret(env, 'DATABASE_PASSWORD', production, { required: true }) ?? '';
  }

  return {
    env: nodeEnv as AppConfig['env'],
    host: env.HOST ?? '0.0.0.0',
    port: parseInteger(env.PORT, 3000, 'PORT', 1, 65535),
    logLevel: env.LOG_LEVEL ?? 'info',
    demoBootstrapEnabled,
    ...(demoLanCidr ? { demoLanCidr } : {}),
    ...(demoSharedNatSourceIp ? { demoSharedNatSourceIp } : {}),
    ...(demoClientDownloadRoot ? { demoClientDownloadRoot } : {}),
    ...(demoOidcProvider ? { demoOidcProvider } : {}),
    trustProxy,
    cookieSecure,
    sessionTtlSeconds: parseInteger(env.SESSION_TTL_SECONDS, 3600, 'SESSION_TTL_SECONDS', 300, 86400),
    sessionSecret: sessionSecret ?? '',
    fieldEncryptionKey: fieldEncryptionKey ?? '',
    migrationsDir: resolve(env.MIGRATIONS_DIR ?? './migrations'),
    publicBaseUrl,
    ...(adminPortalBaseUrl ? { adminPortalBaseUrl } : {}),
    policySigning,
    releaseArtifactSigning,
    oidcSessionBridge,
    tunnelBroker,
    deviceCertificateAuthority,
    deviceCertificateBootstrapAuthorization,
    ...(externalApplicationRuntime ? { externalApplicationRuntime } : {}),
    database,
  };
}
